import * as fs from 'fs';
import * as path from 'path';
import * as core from 'aws-cdk-lib';
import { Template } from 'aws-cdk-lib/assertions';
import { AuthInfrastructure } from '../src/cloudfront/patterns/authInfrastructure';

// AuthLambdaFunctions bundles Python lambdas from src/cloudfront/lambda-bundled/*
// (produced by the compile task into lib/cloudfront/lambda-bundled/*). Link them
// so bundling resolves during tests — same shim the session-backend test uses.
beforeAll(() => {
  const srcBundled = path.join(__dirname, '../src/cloudfront/lambda-bundled');
  const libBundled = path.join(__dirname, '../lib/cloudfront/lambda-bundled');
  if (!fs.existsSync(srcBundled) && fs.existsSync(libBundled)) {
    fs.symlinkSync(libBundled, srcBundled, 'dir');
  }
});

describe('AuthInfrastructure — scope token size guard (Entra, 0.0.53)', () => {
  // The config secret's SecretStringTemplate is an `Fn::Join` object (one
  // member is a CFN token), so serialize the whole thing and assert on the
  // embedded JSON literal fragments — same approach as the Cognito backend test.
  function configSecretTemplate(template: Template): string {
    const secrets = template.findResources('AWS::SecretsManager::Secret');
    const configSecret = Object.values(secrets).find(
      (r: any) => typeof r.Properties?.Name === 'string'
        && r.Properties.Name.startsWith('cloudfront-auth-config-'),
    ) as any;
    expect(configSecret).toBeDefined();
    return JSON.stringify(configSecret.Properties.GenerateSecretString.SecretStringTemplate);
  }

  function base(stackId: string, extra: Record<string, unknown> = {}) {
    const app = new core.App();
    const stack = new core.Stack(app, stackId, { env: { account: '123456789012', region: 'ap-southeast-2' } });
    new AuthInfrastructure(stack, 'Auth', {
      zoneName: 'admin.example.com',
      tenantId: 'tenant-123',
      clientId: 'client-abc',
      oauth2CallbackRoleName: 'oauth2-callback-role',
      appSpec: { name: 'admin' },
      ...extra,
    });
    return Template.fromStack(stack);
  }

  test('without scopeTokenMaxBytes the config secret omits the key (byte-for-byte compatible)', () => {
    const tpl = configSecretTemplate(base('NoCapStack'));
    expect(tpl).not.toContain('scope_token_max_bytes');
  });

  test('with scopeTokenMaxBytes the config secret carries the cap', () => {
    const tpl = configSecretTemplate(base('CapStack', { scopeTokenMaxBytes: 6000 }));
    expect(tpl).toContain('\\"scope_token_max_bytes\\":\\"6000\\"');
  });

  test('authenticationDomain defaults to login.microsoftonline.com and is published to SSM', () => {
    const app = new core.App();
    const stack = new core.Stack(app, 'DomainDefaultStack', { env: { account: '123456789012', region: 'ap-southeast-2' } });
    new AuthInfrastructure(stack, 'Auth', {
      zoneName: 'admin.example.com',
      tenantId: 'tenant-123',
      clientId: 'client-abc',
      oauth2CallbackRoleName: 'oauth2-callback-role',
      appSpec: { name: 'admin' },
    });
    const tpl = configSecretTemplate(Template.fromStack(stack));
    expect(tpl).toContain('\\"azure_authentication_domain\\":\\"login.microsoftonline.com\\"');
  });

  test('authenticationDomain for an External ID tenant is used for the config and OIDC provider', () => {
    const template = base('CiamStack', { authenticationDomain: 'contoso.ciamlogin.com' });
    expect(configSecretTemplate(template)).toContain('\\"azure_authentication_domain\\":\\"contoso.ciamlogin.com\\"');
    template.hasResourceProperties('Custom::AWSCDKOpenIdConnectProvider', {
      Url: 'https://tenant-123.ciamlogin.com/tenant-123/v2.0',
    });
  });

  test('the existing Entra config keys remain present (no regression)', () => {
    const tpl = configSecretTemplate(base('KeysStack'));
    expect(tpl).toContain('azure_tenant_id');
    expect(tpl).toContain('post_auth_hook_url');
    expect(tpl).toContain('jwt_claims_whitelist');
  });
});

describe('AuthInfrastructure — RS256 web-identity half (two-token model)', () => {
  function configSecretTemplate(template: Template): string {
    const secrets = template.findResources('AWS::SecretsManager::Secret');
    const configSecret = Object.values(secrets).find(
      (r: any) => typeof r.Properties?.Name === 'string'
        && r.Properties.Name.startsWith('cloudfront-auth-config-'),
    ) as any;
    expect(configSecret).toBeDefined();
    return JSON.stringify(configSecret.Properties.GenerateSecretString.SecretStringTemplate);
  }

  function build(stackId: string, extra: Record<string, unknown> = {}) {
    const app = new core.App();
    const stack = new core.Stack(app, stackId, { env: { account: '123456789012', region: 'ap-southeast-2' } });
    const auth = new AuthInfrastructure(stack, 'Auth', {
      zoneName: 'admin.example.com',
      tenantId: 'tenant-123',
      clientId: 'client-abc',
      oauth2CallbackRoleName: 'oauth2-callback-role',
      appSpec: { name: 'admin' },
      ...extra,
    });
    return { auth, template: Template.fromStack(stack) };
  }

  test('OFF by default: no asymmetric key, one OIDC provider, no web-identity config', () => {
    const { auth, template } = build('WiOffStack');
    // Only the symmetric secret-encryption key exists (SYMMETRIC_DEFAULT).
    const keys = template.findResources('AWS::KMS::Key');
    const asymmetric = Object.values(keys).filter(
      (r: any) => r.Properties?.KeySpec === 'RSA_2048',
    );
    expect(asymmetric).toHaveLength(0);
    // Exactly one OIDC provider (Entra), no horton-issuer provider.
    template.resourceCountIs('Custom::AWSCDKOpenIdConnectProvider', 1);
    expect(auth.webIdentityOidcProviderArn).toBeUndefined();
    expect(auth.webIdentityKeyArn).toBeUndefined();
    expect(configSecretTemplate(template)).not.toContain('web_identity_signing_key_id');
  });

  test('ON: asymmetric RSA_2048 SIGN_VERIFY key, second OIDC provider, config plumbed', () => {
    const { auth, template } = build('WiOnStack', {
      enableWebIdentityToken: true,
      webIdentityIssuer: 'https://admin.example.com',
    });
    const keys = template.findResources('AWS::KMS::Key');
    const asymmetric = Object.values(keys).filter(
      (r: any) => r.Properties?.KeySpec === 'RSA_2048' && r.Properties?.KeyUsage === 'SIGN_VERIFY',
    );
    expect(asymmetric).toHaveLength(1);
    // Two OIDC providers now: Entra + the horton issuer.
    template.resourceCountIs('Custom::AWSCDKOpenIdConnectProvider', 2);
    expect(auth.webIdentityOidcProviderArn).toBeDefined();
    expect(auth.webIdentityKeyArn).toBeDefined();
    const tpl = configSecretTemplate(template);
    expect(tpl).toContain('web_identity_signing_key_id');
    expect(tpl).toContain('web_identity_issuer');
  });

  test('ON without an issuer is refused', () => {
    expect(() => build('WiNoIssuerStack', { enableWebIdentityToken: true }))
      .toThrow(/webIdentityIssuer/);
  });
});

describe('AuthInfrastructure — KVS HMAC key stays in sync with the secret (#206)', () => {
  // CloudFormation generates a NEW hmac_key whenever the config secret's
  // GenerateSecretString template changes. The KVS copy must re-run exactly
  // then, or the edge validates sessions against a stale key and every login
  // loops with "Invalid or reused state token".
  function build(stackId: string, extra: Record<string, unknown> = {}): Template {
    const app = new core.App();
    const stack = new core.Stack(app, stackId, { env: { account: '123456789012', region: 'ap-southeast-2' } });
    new AuthInfrastructure(stack, 'Auth', {
      zoneName: 'admin.example.com',
      tenantId: 'tenant-123',
      clientId: 'client-abc',
      oauth2CallbackRoleName: 'oauth2-callback-role',
      appSpec: { name: 'admin' },
      ...extra,
    });
    return Template.fromStack(stack);
  }

  function copyProps(template: Template): any {
    const res = Object.values(template.findResources('AWS::CloudFormation::CustomResource')) as any[];
    const copy = res.find((r) => r.Properties?.SecretArn && r.Properties?.KvsArn);
    expect(copy).toBeDefined();
    return copy.Properties;
  }

  test('the copy resource carries the secret template, so it re-runs when the secret is regenerated', () => {
    const props = copyProps(build('CopyTplStack'));
    expect(JSON.stringify(props.SecretTemplate)).toContain('azure_tenant_id');
  });

  test('changing the config (which regenerates the key) changes the copy resource properties', () => {
    const before = copyProps(build('CopyOffStack', { enableRefresh: false }));
    const after = copyProps(build('CopyOnStack', { enableRefresh: true }));
    expect(JSON.stringify(after.SecretTemplate)).not.toEqual(JSON.stringify(before.SecretTemplate));
  });

  test('an unchanged config gives identical properties (no churn on every deploy)', () => {
    const a = copyProps(build('CopyStableA'));
    const b = copyProps(build('CopyStableB'));
    expect(JSON.stringify(a.SecretTemplate)).toEqual(JSON.stringify(b.SecretTemplate));
  });

  test('alarms fire when either writer of the KVS key fails', () => {
    const template = build('CopyAlarmStack');
    const alarms = Object.values(template.findResources('AWS::CloudWatch::Alarm')) as any[];
    const errorAlarms = alarms.filter((a) => a.Properties.MetricName === 'Errors' && a.Properties.Namespace === 'AWS/Lambda');
    expect(errorAlarms.length).toBeGreaterThanOrEqual(2);
    expect(errorAlarms.every((a) => a.Properties.TreatMissingData === 'notBreaching')).toBe(true);
  });
});
