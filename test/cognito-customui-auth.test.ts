import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as core from 'aws-cdk-lib';
import {
  aws_certificatemanager as acm,
  aws_cloudfront as cloudfront,
  aws_cloudfront_origins as origins,
} from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { CognitoCustomUiAuth } from '../src/cloudfront/patterns/cognito-customui-auth';
import { Extension } from '../src/cloudfront/patterns/securedCloudFront';

function synth(configure?: (auth: CognitoCustomUiAuth) => void): Template {
  const app = new core.App();
  const stack = new core.Stack(app, 'TestStack', { env: { account: '123456789012', region: 'us-east-1' } });
  const cert = acm.Certificate.fromCertificateArn(stack, 'Cert', 'arn:aws:acm:us-east-1:123456789012:certificate/abc');
  const auth = new CognitoCustomUiAuth(stack, 'Auth', {
    domainNames: ['shop.example.com'],
    certificate: cert,
    authSsmParamPrefix: '/auth/shop.example.com',
    authRegion: 'us-east-1',
    identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
    defaultBehavior: { origin: new origins.HttpOrigin('origin.example.com') },
  });
  if (configure) {
    configure(auth);
  }
  return Template.fromStack(stack);
}

describe('CognitoCustomUiAuth synthesis', () => {
  test('creates a CloudFront distribution', () => {
    synth().resourceCountIs('AWS::CloudFront::Distribution', 1);
  });

  test('accepts a configSecretName override without breaking synthesis', () => {
    const app = new core.App();
    const stack = new core.Stack(app, 'OverrideStack', { env: { account: '123456789012', region: 'us-east-1' } });
    const cert = acm.Certificate.fromCertificateArn(stack, 'Cert', 'arn:aws:acm:us-east-1:123456789012:certificate/abc');
    new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      configSecretName: 'cognito-auth-config-shop.example.com',
      certificate: cert,
      authSsmParamPrefix: '/cognito-auth/shop.example.com',
      authRegion: 'us-east-1',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
      defaultBehavior: { origin: new origins.HttpOrigin('origin.example.com') },
    });
    Template.fromStack(stack).resourceCountIs('AWS::CloudFront::Distribution', 1);
  });

  test('mounts session-issuance, refresh and logout behaviours', () => {
    const template = synth();
    template.hasResourceProperties('AWS::CloudFront::Distribution', {
      DistributionConfig: Match.objectLike({
        CacheBehaviors: Match.arrayWith([
          Match.objectLike({ PathPattern: '/auth/session' }),
          Match.objectLike({ PathPattern: '/oauth2/refresh' }),
          Match.objectLike({ PathPattern: '/oauth2/logout' }),
        ]),
      }),
    });
  });

  test('the auth endpoint behaviours disable caching (Set-Cookie must reach the viewer)', () => {
    const template = synth();
    // CACHING_DISABLED is the AWS managed policy id.
    template.hasResourceProperties('AWS::CloudFront::Distribution', {
      DistributionConfig: Match.objectLike({
        CacheBehaviors: Match.arrayWith([
          Match.objectLike({ PathPattern: '/auth/session', CachePolicyId: '4135ea2d-6df8-44a3-9df3-4b5a84be39ad' }),
        ]),
      }),
    });
  });

  test('provisions the custom-UI config secret', () => {
    synth().hasResourceProperties('AWS::SecretsManager::Secret', {
      Name: 'cloudfront-customui-config-shop.example.com',
    });
  });

  test('auth endpoint behaviours allow POST (B3: they are POST-driven)', () => {
    const template = synth();
    template.hasResourceProperties('AWS::CloudFront::Distribution', {
      DistributionConfig: Match.objectLike({
        CacheBehaviors: Match.arrayWith([
          Match.objectLike({ PathPattern: '/auth/session', AllowedMethods: Match.arrayWith(['POST']) }),
          Match.objectLike({ PathPattern: '/oauth2/logout', AllowedMethods: Match.arrayWith(['POST']) }),
        ]),
      }),
    });
  });

  test('authEndpointAllowedMethods override is honoured (still includes POST)', () => {
    const app = new core.App();
    const stack = new core.Stack(app, 'MethodsOverride', { env: { account: '123456789012', region: 'us-east-1' } });
    const cert = acm.Certificate.fromCertificateArn(stack, 'Cert', 'arn:aws:acm:us-east-1:123456789012:certificate/abc');
    new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      certificate: cert,
      authSsmParamPrefix: '/auth/shop.example.com',
      authRegion: 'us-east-1',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
      authEndpointAllowedMethods: cloudfront.AllowedMethods.ALLOW_GET_HEAD_OPTIONS,
      defaultBehavior: { origin: new origins.HttpOrigin('origin.example.com') },
    });
    Template.fromStack(stack).hasResourceProperties('AWS::CloudFront::Distribution', {
      DistributionConfig: Match.objectLike({
        CacheBehaviors: Match.arrayWith([
          Match.objectLike({ PathPattern: '/auth/session', AllowedMethods: ['GET', 'HEAD', 'OPTIONS'] }),
        ]),
      }),
    });
  });

  test('minimumProtocolVersion defaults to the current-generation policy (H2: no silent downgrade)', () => {
    synth().hasResourceProperties('AWS::CloudFront::Distribution', {
      DistributionConfig: Match.objectLike({
        ViewerCertificate: Match.objectLike({ MinimumProtocolVersion: 'TLSv1.2_2025' }),
      }),
    });
  });

  test('minimumProtocolVersion prop overrides the default', () => {
    const app = new core.App();
    const stack = new core.Stack(app, 'TlsOverride', { env: { account: '123456789012', region: 'us-east-1' } });
    const cert = acm.Certificate.fromCertificateArn(stack, 'Cert', 'arn:aws:acm:us-east-1:123456789012:certificate/abc');
    new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      certificate: cert,
      authSsmParamPrefix: '/auth/shop.example.com',
      authRegion: 'us-east-1',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
      minimumProtocolVersion: cloudfront.SecurityPolicyProtocol.TLS_V1_2_2021,
      defaultBehavior: { origin: new origins.HttpOrigin('origin.example.com') },
    });
    Template.fromStack(stack).hasResourceProperties('AWS::CloudFront::Distribution', {
      DistributionConfig: Match.objectLike({
        ViewerCertificate: Match.objectLike({ MinimumProtocolVersion: 'TLSv1.2_2021' }),
      }),
    });
  });

  test('attaches a WAF web ACL when webAclId is provided (create mode)', () => {
    const app = new core.App();
    const stack = new core.Stack(app, 'WafStack', { env: { account: '123456789012', region: 'us-east-1' } });
    const cert = acm.Certificate.fromCertificateArn(stack, 'Cert', 'arn:aws:acm:us-east-1:123456789012:certificate/abc');
    new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      certificate: cert,
      authSsmParamPrefix: '/auth/shop.example.com',
      authRegion: 'us-east-1',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
      webAclId: 'arn:aws:wafv2:us-east-1:123456789012:global/webacl/test/abc',
      defaultBehavior: { origin: new origins.HttpOrigin('origin.example.com') },
    });
    Template.fromStack(stack).hasResourceProperties('AWS::CloudFront::Distribution', {
      DistributionConfig: Match.objectLike({ WebACLId: 'arn:aws:wafv2:us-east-1:123456789012:global/webacl/test/abc' }),
    });
  });

  test('a protected behaviour attaches a viewer-request function', () => {
    const template = synth((auth) => {
      auth.addBehavior('/account/*', new origins.HttpOrigin('origin.example.com'), { extensions: [Extension.REQUIRE_AUTH] });
    });
    template.hasResourceProperties('AWS::CloudFront::Distribution', {
      DistributionConfig: Match.objectLike({
        CacheBehaviors: Match.arrayWith([
          Match.objectLike({
            PathPattern: '/account/*',
            FunctionAssociations: Match.arrayWith([
              Match.objectLike({ EventType: 'viewer-request' }),
            ]),
          }),
        ]),
      }),
    });
  });

  test('omitting refresh/logout endpoints drops their behaviours', () => {
    const app = new core.App();
    const stack = new core.Stack(app, 'S2', { env: { account: '123456789012', region: 'us-east-1' } });
    const cert = acm.Certificate.fromCertificateArn(stack, 'Cert', 'arn:aws:acm:us-east-1:123456789012:certificate/abc');
    new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      certificate: cert,
      authSsmParamPrefix: '/auth/shop.example.com',
      authRegion: 'us-east-1',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
      enableRefreshEndpoint: false,
      enableLogoutEndpoint: false,
      defaultBehavior: { origin: new origins.HttpOrigin('origin.example.com') },
    });
    const template = Template.fromStack(stack);
    const behaviors = template.toJSON().Resources;
    const distsJson = JSON.stringify(behaviors);
    expect(distsJson).toContain('/auth/session');
    expect(distsJson).not.toContain('/oauth2/refresh');
    expect(distsJson).not.toContain('/oauth2/logout');
  });
});

describe('CognitoCustomUiAuth attach mode', () => {
  function attachStack(): { stack: core.Stack; dist: cloudfront.Distribution; auth: CognitoCustomUiAuth } {
    const app = new core.App();
    const stack = new core.Stack(app, 'AttachStack', { env: { account: '123456789012', region: 'us-east-1' } });
    const dist = new cloudfront.Distribution(stack, 'Existing', {
      defaultBehavior: { origin: new origins.HttpOrigin('origin.example.com') },
    });
    const auth = new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      authSsmParamPrefix: '/auth/shop.example.com',
      authRegion: 'us-east-1',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
      distribution: dist,
      authEndpointOrigin: new origins.HttpOrigin('origin.example.com'),
    });
    return { stack, dist, auth };
  }

  test('adds auth endpoints to the passed distribution without creating a new one', () => {
    const { stack } = attachStack();
    const template = Template.fromStack(stack);
    template.resourceCountIs('AWS::CloudFront::Distribution', 1);
    template.hasResourceProperties('AWS::CloudFront::Distribution', {
      DistributionConfig: Match.objectLike({
        CacheBehaviors: Match.arrayWith([
          Match.objectLike({ PathPattern: '/auth/session' }),
          Match.objectLike({ PathPattern: '/oauth2/refresh' }),
          Match.objectLike({ PathPattern: '/oauth2/logout' }),
        ]),
      }),
    });
  });

  test('protect() adds a viewer-request auth function on a protected path', () => {
    const { stack, auth } = attachStack();
    auth.protect('/account/*', new origins.HttpOrigin('origin.example.com'));
    const template = Template.fromStack(stack);
    template.hasResourceProperties('AWS::CloudFront::Distribution', {
      DistributionConfig: Match.objectLike({
        CacheBehaviors: Match.arrayWith([
          Match.objectLike({
            PathPattern: '/account/*',
            FunctionAssociations: Match.arrayWith([Match.objectLike({ EventType: 'viewer-request' })]),
          }),
        ]),
      }),
    });
  });

  test('exposes a composed authFunction for the consumer to compose elsewhere', () => {
    const { auth } = attachStack();
    expect(auth.authFunction).toBeDefined();
  });

  test('attach mode requires authEndpointOrigin', () => {
    const app = new core.App();
    const stack = new core.Stack(app, 'AttachErr', { env: { account: '123456789012', region: 'us-east-1' } });
    const dist = new cloudfront.Distribution(stack, 'Existing', {
      defaultBehavior: { origin: new origins.HttpOrigin('origin.example.com') },
    });
    expect(() => new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      authSsmParamPrefix: '/auth/shop.example.com',
      authRegion: 'us-east-1',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
      distribution: dist,
    })).toThrow(/authEndpointOrigin is required/);
  });

  test('create mode requires defaultBehavior and certificate', () => {
    const app = new core.App();
    const stack = new core.Stack(app, 'CreateErr', { env: { account: '123456789012', region: 'us-east-1' } });
    expect(() => new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      authSsmParamPrefix: '/auth/shop.example.com',
      authRegion: 'us-east-1',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
    })).toThrow(/defaultBehavior and certificate are required/);
  });
});

describe('CognitoCustomUiAuth default-behaviour functions (no L1 override)', () => {
  function stackWithGeo() {
    const app = new core.App();
    const stack = new core.Stack(app, 'GeoStack', { env: { account: '123456789012', region: 'us-east-1' } });
    const cert = acm.Certificate.fromCertificateArn(stack, 'Cert', 'arn:aws:acm:us-east-1:123456789012:certificate/abc');
    const geo = new cloudfront.Function(stack, 'Geo', {
      code: cloudfront.FunctionCode.fromInline('function handler(event){return event.request}'),
      runtime: cloudfront.FunctionRuntime.JS_2_0,
    });
    return { app, stack, cert, geo };
  }

  test('a consumer viewer-request function on the PUBLIC default behaviour is attached natively', () => {
    const { stack, cert, geo } = stackWithGeo();
    new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      certificate: cert,
      authSsmParamPrefix: '/auth/shop.example.com',
      authRegion: 'us-east-1',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
      defaultBehavior: {
        origin: new origins.HttpOrigin('origin.example.com'),
        functionAssociations: [{ function: geo, eventType: cloudfront.FunctionEventType.VIEWER_REQUEST }],
      },
    });
    Template.fromStack(stack).hasResourceProperties('AWS::CloudFront::Distribution', {
      DistributionConfig: Match.objectLike({
        DefaultCacheBehavior: Match.objectLike({
          FunctionAssociations: Match.arrayWith([Match.objectLike({ EventType: 'viewer-request' })]),
        }),
      }),
    });
  });

  test('throws if auth and a consumer function both claim viewer-request on the default behaviour', () => {
    const { stack, cert, geo } = stackWithGeo();
    expect(() => new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      certificate: cert,
      authSsmParamPrefix: '/auth/shop.example.com',
      authRegion: 'us-east-1',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
      defaultExtensions: [Extension.REQUIRE_AUTH],
      defaultBehavior: {
        origin: new origins.HttpOrigin('origin.example.com'),
        functionAssociations: [{ function: geo, eventType: cloudfront.FunctionEventType.VIEWER_REQUEST }],
      },
    })).toThrow(/one function per event type per behaviour/);
  });
});

describe('CognitoCustomUiAuth edge config generation', () => {
  // Regression for the EXTRA_SECRET_NAME unresolved-token bug: the edge Lambdas'
  // generated config_generated.py must carry the LITERAL extra-config secret
  // name, never a CDK token. A token (from `extraConfigSecret.secretName`, which
  // CloudFormation derives from the ARN at deploy time) renders at synth as
  // `${Token[Fn::Join.NNNN]}`; the edge then calls GetSecretValue with an
  // invalid name, the extra config (post_auth_hook_url, kvs_arn,
  // post_auth_hook_secret_arn) never loads, and the identity-linking hook is
  // silently skipped so no customer_id is ever stamped.
  test('bakes a LITERAL EXTRA_SECRET_NAME into config_generated.py (no unresolved CDK token)', () => {
    const outdir = fs.mkdtempSync(path.join(os.tmpdir(), 'customui-synth-'));
    const app = new core.App({ outdir });
    const stack = new core.Stack(app, 'ConfigGenStack', { env: { account: '123456789012', region: 'us-east-1' } });
    const cert = acm.Certificate.fromCertificateArn(stack, 'Cert', 'arn:aws:acm:us-east-1:123456789012:certificate/abc');
    new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      certificate: cert,
      authSsmParamPrefix: '/auth/shop.example.com',
      authRegion: 'us-east-1',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
      defaultBehavior: { origin: new origins.HttpOrigin('origin.example.com') },
    });
    app.synth();

    // Collect every bundled config_generated.py the local bundler wrote.
    const configs: string[] = [];
    const walk = (dir: string): void => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(p);
        } else if (entry.name === 'config_generated.py') {
          configs.push(fs.readFileSync(p, 'utf8'));
        }
      }
    };
    walk(outdir);

    expect(configs.length).toBeGreaterThan(0);
    for (const content of configs) {
      expect(content).not.toMatch(/\$\{Token\[/);
      expect(content).toContain('EXTRA_SECRET_NAME = "cloudfront-customui-config-shop.example.com"');
    }
  });

  // Regression for the EXTRA_SECRET_REGION cross-region bug: the base config
  // secret lives in authRegion, but extraConfigSecret is created in THIS
  // construct's own (edge) stack. When those regions differ, a single
  // Secrets Manager client keyed on CONFIG_REGION looks the extra secret up in
  // the WRONG region, where it does not exist, so GetSecretValue returns
  // AccessDenied, the extra config never loads, and the identity-linking hook is
  // silently skipped. The generated config must bake EXTRA_SECRET_REGION to the
  // edge-stack region and use a region-specific client for the extra lookup.
  test('bakes EXTRA_SECRET_REGION and uses a region-specific extra client when regions differ', () => {
    const outdir = fs.mkdtempSync(path.join(os.tmpdir(), 'customui-synth-region-'));
    const app = new core.App({ outdir });
    // Edge stack in us-east-1 (where extraConfigSecret is created); base config
    // secret in eu-west-2 (authRegion) — the real cross-region shape on dev.
    const stack = new core.Stack(app, 'ConfigGenRegionStack', { env: { account: '123456789012', region: 'us-east-1' } });
    const cert = acm.Certificate.fromCertificateArn(stack, 'Cert', 'arn:aws:acm:us-east-1:123456789012:certificate/abc');
    new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      certificate: cert,
      authSsmParamPrefix: '/auth/shop.example.com',
      authRegion: 'eu-west-2',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
      defaultBehavior: { origin: new origins.HttpOrigin('origin.example.com') },
    });
    app.synth();

    const configs: string[] = [];
    const walk = (dir: string): void => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(p);
        } else if (entry.name === 'config_generated.py') {
          configs.push(fs.readFileSync(p, 'utf8'));
        }
      }
    };
    walk(outdir);

    expect(configs.length).toBeGreaterThan(0);
    for (const content of configs) {
      expect(content).not.toMatch(/\$\{Token\[/);
      // Base secret is looked up in authRegion; extra secret in the edge-stack region.
      expect(content).toContain('CONFIG_REGION = "eu-west-2"');
      expect(content).toContain('EXTRA_SECRET_REGION = "us-east-1"');
      // The extra lookup must go through the region-specific extra client.
      expect(content).toContain('_extra_client().get_secret_value(SecretId=EXTRA_SECRET_NAME)');
    }
  });
});

describe('CognitoCustomUiAuth asset determinism (regression: CloudFront churn)', () => {
  // Collect the S3Key of every session Lambda@Edge function in a synthesised
  // template. These are the assets that used to churn: a random mkdtemp path in
  // bundling.volumes[].hostPath was folded into the CUSTOM asset hash by CDK, so
  // the S3 key changed on every synth for byte-identical code, publishing a fresh
  // Lambda@Edge version and forcing a CloudFront distribution update every deploy.
  const edgeFnS3Keys = (template: Template): string[] => {
    const fns = template.findResources('AWS::Lambda::Function');
    return Object.values(fns)
      .map((r: any) => r.Properties?.Code?.S3Key)
      .filter((k: unknown): k is string => typeof k === 'string')
      .sort();
  };

  test('two synths of identical config produce identical edge-function asset hashes', () => {
    const a = edgeFnS3Keys(synth());
    const b = edgeFnS3Keys(synth());
    expect(a.length).toBeGreaterThan(0);
    expect(b).toEqual(a);
  });
});

describe('CognitoCustomUiAuth extraConfigSecretName', () => {
  function build(overrides: Record<string, unknown>): { template: Template; configs: string[] } {
    const outdir = fs.mkdtempSync(path.join(os.tmpdir(), 'customui-secretname-'));
    const app = new core.App({ outdir });
    const stack = new core.Stack(app, 'SecretNameStack', { env: { account: '123456789012', region: 'us-east-1' } });
    const cert = acm.Certificate.fromCertificateArn(stack, 'Cert', 'arn:aws:acm:us-east-1:123456789012:certificate/abc');
    new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      certificate: cert,
      authSsmParamPrefix: '/auth/shop.example.com',
      authRegion: 'us-east-1',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
      defaultBehavior: { origin: new origins.HttpOrigin('origin.example.com') },
      ...overrides,
    });
    const template = Template.fromStack(stack);
    app.synth();
    const configs: string[] = [];
    const walk = (dir: string): void => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(p);
        } else if (entry.name === 'config_generated.py') {
          configs.push(fs.readFileSync(p, 'utf8'));
        }
      }
    };
    walk(outdir);
    return { template, configs };
  }

  test('default name is unchanged in the secret and the generated config', () => {
    const { template, configs } = build({});
    template.hasResourceProperties('AWS::SecretsManager::Secret', {
      Name: 'cloudfront-customui-config-shop.example.com',
      Description: 'Custom-UI auth config overrides for shop.example.com',
    });
    expect(configs.length).toBeGreaterThan(0);
    for (const c of configs) {
      expect(c).toContain('EXTRA_SECRET_NAME = "cloudfront-customui-config-shop.example.com"');
    }
  });

  test('an explicit name is used by the secret AND the generated config', () => {
    const { template, configs } = build({ extraConfigSecretName: 'cloudfront-customui-config-new/shop.example.com' });
    template.hasResourceProperties('AWS::SecretsManager::Secret', { Name: 'cloudfront-customui-config-new/shop.example.com' });
    template.resourcePropertiesCountIs('AWS::SecretsManager::Secret', { Name: 'cloudfront-customui-config-shop.example.com' }, 0);
    expect(configs.length).toBeGreaterThan(0);
    for (const c of configs) {
      expect(c).toContain('EXTRA_SECRET_NAME = "cloudfront-customui-config-new/shop.example.com"');
      expect(c).toContain('BASE_SECRET_NAME = "cloudfront-auth-config-shop.example.com"');
    }
  });

  test('empty domainNames works when both secret names are given', () => {
    const { template, configs } = build({
      domainNames: [],
      configSecretName: 'base-name',
      extraConfigSecretName: 'extra-name',
    });
    template.hasResourceProperties('AWS::SecretsManager::Secret', { Name: 'extra-name' });
    for (const c of configs) {
      expect(c).toContain('EXTRA_SECRET_NAME = "extra-name"');
      expect(c).not.toContain('undefined');
    }
  });

  test('empty domainNames without both names throws', () => {
    expect(() => build({ domainNames: [] })).toThrow(/domainNames is empty/);
    expect(() => build({ domainNames: [], configSecretName: 'base-name' })).toThrow(/domainNames is empty/);
    expect(() => build({ domainNames: [], extraConfigSecretName: 'extra-name' })).toThrow(/domainNames is empty/);
  });

  test.each(['', 'has space', 'bad*char', 'a'.repeat(513)])('invalid name (case %#) throws', (name) => {
    expect(() => build({ extraConfigSecretName: name })).toThrow(/extraConfigSecretName must be 1-512/);
  });

  test('a token name skips validation', () => {
    expect(() => build({ extraConfigSecretName: core.Lazy.string({ produce: () => 'x' }) })).not.toThrow(/extraConfigSecretName must be/);
  });
});

describe('CognitoCustomUiAuth viewer certificate', () => {
  function distributionConfig(overrides: Record<string, unknown>, withCert = true): any {
    const app = new core.App();
    const stack = new core.Stack(app, 'CertStack', { env: { account: '123456789012', region: 'us-east-1' } });
    const cert = acm.Certificate.fromCertificateArn(stack, 'Cert', 'arn:aws:acm:us-east-1:123456789012:certificate/abc');
    new CognitoCustomUiAuth(stack, 'Auth', {
      domainNames: ['shop.example.com'],
      ...(withCert ? { certificate: cert } : {}),
      authSsmParamPrefix: '/auth/shop.example.com',
      authRegion: 'us-east-1',
      identityLinkingHookUrl: 'https://shop.example.com/hooks/identity',
      defaultBehavior: { origin: new origins.HttpOrigin('origin.example.com') },
      ...overrides,
    });
    const dists = Template.fromStack(stack).findResources('AWS::CloudFront::Distribution');
    return Object.values(dists)[0].Properties.DistributionConfig;
  }
  const noHosts = { domainNames: [], configSecretName: 'base-name', extraConfigSecretName: 'extra-name' };

  test('empty domainNames without a certificate uses only the CloudFront default certificate', () => {
    const cfg = distributionConfig(noHosts, false);
    expect(cfg.ViewerCertificate).toEqual({ CloudFrontDefaultCertificate: true });
    expect(cfg.Aliases ?? []).toEqual([]);
  });

  test('empty domainNames ignores a passed certificate and minimumProtocolVersion', () => {
    const cfg = distributionConfig({ ...noHosts, minimumProtocolVersion: cloudfront.SecurityPolicyProtocol.TLS_V1_2_2021 });
    expect(cfg.ViewerCertificate).toEqual({ CloudFrontDefaultCertificate: true });
    expect(cfg.Aliases ?? []).toEqual([]);
  });

  test('non-empty domainNames still requires the certificate', () => {
    expect(() => distributionConfig({}, false)).toThrow(/certificate are required/);
  });

  test('non-empty domainNames keeps the TLS_V1_2_2025 floor by default', () => {
    const cfg = distributionConfig({});
    expect(cfg.Aliases).toEqual(['shop.example.com']);
    expect(cfg.ViewerCertificate).toMatchObject({
      AcmCertificateArn: 'arn:aws:acm:us-east-1:123456789012:certificate/abc',
      MinimumProtocolVersion: 'TLSv1.2_2025',
      SslSupportMethod: 'sni-only',
    });
  });
});
