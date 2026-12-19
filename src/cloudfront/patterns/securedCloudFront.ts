import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import * as core from 'aws-cdk-lib';
import {
  aws_cloudfront as cloudfront,
  aws_secretsmanager as secretsmanager,
  aws_kms as kms,
  aws_iam as iam,
  aws_lambda as lambda,
  aws_s3 as s3,
  aws_ssm as ssm,
} from 'aws-cdk-lib';
import * as constructs from 'constructs';
import { AuthSecurityTable } from '../authSecurityTable';
import { FunctionComposer, minifyFunctionCode } from '../cloudfront-functions/function-composer';
import { deterministicConfigDir } from '../edgeAssetHash';

/**
 * Compute a deterministic hash for a Lambda asset bundle based on source
 * directory contents and generated config. This prevents spurious Lambda
 * version rotations on every CDK synth.
 */
function computeAssetHash(sourceDir: string, generatedConfig: string): string {
  const hash = crypto.createHash('sha256');
  hash.update(generatedConfig);

  // Hash all source files deterministically (sorted by name)
  const files = fs.readdirSync(sourceDir).sort();
  for (const file of files) {
    const filePath = path.join(sourceDir, file);
    const stat = fs.statSync(filePath);
    if (stat.isFile()) {
      hash.update(file);
      hash.update(fs.readFileSync(filePath));
    }
  }

  // Include pre-bundled deps hash if they exist
  const bundledDepsDir = path.join(sourceDir, '../../lambda-bundled', path.basename(sourceDir));
  if (fs.existsSync(bundledDepsDir)) {
    const depFiles = fs.readdirSync(bundledDepsDir).sort();
    for (const file of depFiles) {
      const filePath = path.join(bundledDepsDir, file);
      const stat = fs.statSync(filePath);
      if (stat.isFile()) {
        hash.update(`dep:${file}`);
        hash.update(fs.readFileSync(filePath));
      }
    }
  }

  return hash.digest('hex');
}

export enum Extension {
  REQUIRE_AUTH = 'REQUIRE_AUTH',
  REQUIRE_TLS_13 = 'REQUIRE_TLS_13',
  REWRITE_TO_INDEX_HTML = 'REWRITE_TO_INDEX_HTML',
}

export enum RoleMatchMode {
  OR = 'OR',
  AND = 'AND',
}

export interface ExtensionConfig<TRole extends string = string> {
  readonly requiredRoles?: readonly TRole[];
  readonly roleMatchMode?: RoleMatchMode;
}

export interface AddBehaviorOptions<TRole extends string = string> {
  readonly extensions?: Extension[];
  readonly extensionConfig?: ExtensionConfig<TRole>;
  readonly behaviorOptions?: Omit<cloudfront.BehaviorOptions, 'origin'>;
}

export interface CloudFrontWithAzureAuthSplitProps<TRole extends string = string> {
  readonly defaultBehavior: cloudfront.BehaviorOptions;
  readonly additionalBehaviors?: Record<string, Omit<cloudfront.BehaviorOptions, 'edgeLambdas'>>;
  readonly domainNames: string[];
  readonly certificate: any;
  readonly redirectUri?: string;
  readonly cookieDomain?: string;
  readonly webAclId?: string;
  readonly hmacSecretRotationSchedule?: core.Duration;
  readonly securityAlertsTopicArn?: string;
  readonly sessionRevocationTopicArn?: string;
  readonly autoRevokeOnReuse?: boolean;
  readonly jwtClaimsWhitelist?: string[];
  readonly auditLogRetentionDays?: number;
  readonly auditArchiveRetentionDays?: number;
  readonly authSsmParamPrefix: string;
  readonly authRegion: string;
  /**
   * Override the config secret name that the OAuth callback / logout / refresh
   * Lambdas read. Defaults to `cloudfront-auth-config-${domainNames[0]}`.
   * Set this when the AuthInfrastructure created the config secret under a
   * different name (e.g. a shared zone name that serves multiple subdomains).
   */
  readonly authConfigSecretName?: string;
  readonly createOAuthCallback?: boolean;
  readonly defaultExtensions?: Extension[];
  readonly defaultExtensionConfig?: ExtensionConfig<TRole>;
  readonly defaultRootObject?: string;
  readonly errorResponsePagePath?: string;
  /** Whether to add custom error responses (SPA routing). Defaults to false. */
  readonly enableErrorResponses?: boolean;
  readonly enableUserInfoInjection?: boolean;
  readonly userInfoNameFields?: string[];
  /** Enable CloudFront standard access logging. @default false */
  readonly enableAccessLogging?: boolean;
  /** S3 bucket for access logs. If not provided, a bucket will be created. @default auto-created bucket */
  readonly accessLogBucket?: s3.IBucket;
  /** Prefix for access log files. @default 'cdn-logs/' */
  readonly accessLogPrefix?: string;
  /** Number of days before access logs transition to Infrequent Access. @default 30 */
  readonly accessLogTransitionDays?: number;
  /** Number of days before access logs are deleted. @default 365 */
  readonly accessLogExpirationDays?: number;
  /** Require MFA (amr claim must contain 'mfa'). Defence in depth — primary enforcement should be via Entra Conditional Access. @default false */
  readonly requireMfa?: boolean;
  /** Enable stripping and injection of identity claim headers on origin-bound requests. @default false */
  readonly enableHeaderInjection?: boolean;
  /** Map of HTTP header name to JWT claim key for header injection. Only used when enableHeaderInjection is true. e.g. { 'x-customer-id': 'customer_id', 'x-customer-email': 'email' } */
  readonly headerInjectionClaims?: Record<string, string>;
  /**
   * Enable the /oauth2/refresh endpoint for silent token renewal. When true, expired-but-valid
   * tokens redirect to refresh instead of Entra login, the Entra authorize request adds
   * `offline_access` (so a refresh token is issued), and the session cookies outlive the JWT.
   * With `enableWebIdentityToken` the OAuth callback function serves the route and re-mints
   * BOTH cookies; otherwise a standalone HMAC-only refresh Lambda is deployed.
   * The auth config secret must also have `enable_refresh` true (AuthInfrastructure `enableRefresh`).
   * @default false
   */
  readonly enableRefreshEndpoint?: boolean;
  /** Enable the /oauth2/logout endpoint for explicit session termination. When true, deploys a Logout Lambda that clears cookies, revokes the session, and redirects to Entra /logout. @default false */
  readonly enableLogoutEndpoint?: boolean;
  /** URL for the post-auth identity hook. Called after successful token exchange to resolve application-specific claims (e.g., customer_id). Must be an internal URL (ALB/Lambda). @default undefined (no hook) */
  readonly postAuthHookUrl?: string;
  /** Timeout in seconds for the post-auth identity hook call. @default 3 */
  readonly postAuthHookTimeout?: number;
  /** Whether to fail closed (deny auth) if the post-auth hook returns an error or is unavailable. @default true */
  readonly postAuthHookFailClosed?: boolean;
  /**
   * ARN of the Lambda function that backs the post-auth hook Function URL, when
   * that URL is an IAM-gated (`AWS_IAM`) Lambda Function URL the edge mint
   * SigV4-signs. Setting this grants the edge mint role an IDENTITY-side
   * `lambda:InvokeFunctionUrl` + `lambda:InvokeFunction` on that function — which
   * is what authorizes a SAME-ACCOUNT caller of an `AWS_IAM` Function URL (a
   * resource-based policy alone does not: AWS evaluates same-account Function-URL
   * callers through their identity policy). Without this grant the signed edge
   * call is refused 403 and, with `postAuthHookFailClosed`, the mint returns the
   * 503 "Identity resolution unavailable" seen at login. Omit for a public hook
   * URL or no hook. @default undefined (no grant)
   */
  readonly postAuthHookFunctionArn?: string;
  /**
   * Enable the RS256 **web-identity token** half of the two-token model on the
   * mint. Must match the `enableWebIdentityToken` set on the `AuthInfrastructure`
   * that published this prefix (the mint signs with the key AuthInfrastructure
   * created). When true, the edge role is granted `kms:Sign` + `kms:GetPublicKey`
   * on the web-identity key and the mint's generated config carries the issuer.
   * @default false
   */
  readonly enableWebIdentityToken?: boolean;
  /**
   * Issuer (`iss`/`aud`) for the RS256 web-identity token; must match the
   * `AuthInfrastructure` value. Required when {@link enableWebIdentityToken} is
   * true.
   */
  readonly webIdentityIssuer?: string;
  /**
   * Path the JWKS is served at. @default '/.well-known/jwks.json'
   */
  readonly jwksPath?: string;
}

export class SecuredCloudFront<TRole extends string = string> extends constructs.Construct {

  public readonly distribution: cloudfront.Distribution;
  public readonly configSecret: secretsmanager.ISecret;
  public readonly secretArn: string;
  public readonly kmsKey: kms.IKey;
  public readonly authSecurityTable: AuthSecurityTable;
  public readonly auditLogArchive: any;
  public readonly lambdaEdgeRole: iam.Role;
  public readonly accessLogBucket?: s3.IBucket;
  private readonly authCheckFunction: cloudfront.Function;
  private readonly userInfoFunction?: cloudfront.Function;
  private readonly functionComposer: FunctionComposer;
  private readonly composedFunctions: Map<string, cloudfront.Function>;
  private lastCreatedFunction: cloudfront.Function | undefined;
  private readonly tlsOriginRequestPolicy: cloudfront.OriginRequestPolicy;
  private readonly tenantId: string;
  private readonly authenticationDomain: string;
  private readonly clientId: string;
  private readonly redirectUri: string;
  private readonly cookieDomain: string;
  private readonly kvs: cloudfront.IKeyValueStore;
  private readonly requireMfa: boolean;
  private readonly enableHeaderInjection: boolean;
  private readonly headerInjectionClaims: Record<string, string>;
  private readonly enableRefreshEndpoint: boolean;

  constructor(scope: constructs.Construct, id: string, props: CloudFrontWithAzureAuthSplitProps<TRole>) {
    super(scope, id);

    const redirectUri = this.determineRedirectUri(props.redirectUri, props.domainNames);

    const p = props.authSsmParamPrefix;
    const configSecretArn = ssm.StringParameter.valueForStringParameter(this, `${p}/configSecretArn`);
    const kmsKeyArn = ssm.StringParameter.valueForStringParameter(this, `${p}/kmsKeyArn`);
    const authTableArn = ssm.StringParameter.valueForStringParameter(this, `${p}/authTableArn`);
    const kvsArn = ssm.StringParameter.valueForStringParameter(this, `${p}/kvsArn`);
    const tenantId = ssm.StringParameter.valueForStringParameter(this, `${p}/tenantId`);
    const authenticationDomain = ssm.StringParameter.valueForStringParameter(this, `${p}/authenticationDomain`);
    const clientId = ssm.StringParameter.valueForStringParameter(this, `${p}/clientId`);
    const oauth2CallbackRoleName = ssm.StringParameter.valueForStringParameter(this, `${p}/oauth2CallbackRoleName`);

    // RS256 web-identity half (opt-in, must match AuthInfrastructure). Read the
    // asymmetric signing-key ARN + its region so the edge role can kms:Sign.
    const enableWebIdentityToken = props.enableWebIdentityToken ?? false;
    const webIdentityKeyArn = enableWebIdentityToken
      ? ssm.StringParameter.valueForStringParameter(this, `${p}/webIdentityKeyArn`)
      : undefined;
    // The asymmetric signing key is created by AuthInfrastructure in the auth
    // region, which is exactly `props.authRegion`. Use that concrete string for
    // the mint's kms:Sign region — NOT an ssm.valueForStringParameter read,
    // whose value is a deploy-time CDK token that would serialize into the
    // generated Python as the literal `${Token[...]}` and make the Lambda@Edge
    // throw at init (CloudFront 500 "Configuration error").
    if (enableWebIdentityToken && !props.webIdentityIssuer) {
      throw new Error('enableWebIdentityToken requires webIdentityIssuer (must match the AuthInfrastructure value).');
    }

    this.configSecret = secretsmanager.Secret.fromSecretCompleteArn(this, 'ImportedSecret', configSecretArn);
    this.kmsKey = kms.Key.fromKeyArn(this, 'ImportedKey', kmsKeyArn);
    this.authSecurityTable = { table: { tableArn: authTableArn } } as any;
    this.auditLogArchive = null;
    this.secretArn = configSecretArn;

    this.lambdaEdgeRole = new iam.Role(this, 'LambdaEdgeRole', {
      roleName: oauth2CallbackRoleName,
      assumedBy: new iam.CompositePrincipal(
        new iam.ServicePrincipal('lambda.amazonaws.com'),
        new iam.ServicePrincipal('edgelambda.amazonaws.com'),
      ),
      managedPolicies: [
        iam.ManagedPolicy.fromAwsManagedPolicyName('service-role/AWSLambdaBasicExecutionRole'),
      ],
    });

    // we need to add these directly, rather than use grant methods, to avoid circular dependnacies.
    this.lambdaEdgeRole.addToPolicy(new iam.PolicyStatement({
      effect: iam.Effect.ALLOW,
      actions: ['secretsmanager:GetSecretValue', 'secretsmanager:DescribeSecret'],
      resources: [configSecretArn],
    }));

    this.lambdaEdgeRole.addToPolicy(new iam.PolicyStatement({
      effect: iam.Effect.ALLOW,
      actions: ['kms:Decrypt'],
      resources: [kmsKeyArn],
    }));

    this.lambdaEdgeRole.addToPolicy(new iam.PolicyStatement({
      effect: iam.Effect.ALLOW,
      actions: ['dynamodb:GetItem', 'dynamodb:PutItem', 'dynamodb:Query', 'dynamodb:Scan', 'dynamodb:UpdateItem', 'dynamodb:DeleteItem'],
      resources: [authTableArn],
    }));

    this.lambdaEdgeRole.addToPolicy(new iam.PolicyStatement({
      effect: iam.Effect.ALLOW,
      actions: ['sts:GetWebIdentityToken'],
      resources: ['*'],
    }));

    // When the post-auth hook is an IAM-gated (AWS_IAM) Lambda Function URL that
    // the mint SigV4-signs, the edge role must hold an IDENTITY-side grant to
    // invoke it: for a SAME-ACCOUNT caller of an AWS_IAM Function URL, AWS
    // authorizes through the caller's identity policy, not the function's
    // resource policy. Both lambda:InvokeFunctionUrl and lambda:InvokeFunction
    // are granted (Function URLs created from Oct 2025 require both). Direct
    // addToPolicy (not a grant method) to stay consistent with the statements
    // above and avoid a cross-stack/cross-region circular dependency on the
    // resolver, which lives in the auth region.
    if (props.postAuthHookFunctionArn) {
      this.lambdaEdgeRole.addToPolicy(new iam.PolicyStatement({
        effect: iam.Effect.ALLOW,
        actions: ['lambda:InvokeFunctionUrl', 'lambda:InvokeFunction'],
        resources: [props.postAuthHookFunctionArn],
      }));
    }

    // RS256 web-identity half: let the mint sign the role-assumption token with
    // the asymmetric key (kms:Sign) and build the JWKS (kms:GetPublicKey). The
    // private key never leaves KMS. Granted only when the feature is enabled.
    if (enableWebIdentityToken && webIdentityKeyArn) {
      this.lambdaEdgeRole.addToPolicy(new iam.PolicyStatement({
        effect: iam.Effect.ALLOW,
        actions: ['kms:Sign', 'kms:GetPublicKey'],
        resources: [webIdentityKeyArn],
      }));
    }

    this.lambdaEdgeRole.addToPolicy(new iam.PolicyStatement({
      effect: iam.Effect.ALLOW,
      actions: ['cloudfront-keyvaluestore:PutKey', 'cloudfront-keyvaluestore:DescribeKeyValueStore'],
      resources: [kvsArn],
    }));

    const kvs = cloudfront.KeyValueStore.fromKeyValueStoreArn(this, 'KVS', kvsArn);
    this.kvs = kvs;
    this.tenantId = tenantId;
    this.authenticationDomain = authenticationDomain;
    this.clientId = clientId;
    this.redirectUri = redirectUri;
    this.cookieDomain = props.cookieDomain || '';
    this.requireMfa = props.requireMfa ?? false;
    this.enableHeaderInjection = props.enableHeaderInjection ?? false;
    this.headerInjectionClaims = props.headerInjectionClaims ?? {};
    this.enableRefreshEndpoint = props.enableRefreshEndpoint ?? false;

    const configPyContent = `# Generated configuration
import json
import boto3
import os
import logging

logger = logging.getLogger()

# Secret name and region - these must be concrete values, not CloudFormation tokens
# The secret name is constructed from the domain name
CONFIG_SECRET_NAME = '${props.authConfigSecretName ?? `cloudfront-auth-config-${props.domainNames[0]}`}'
CONFIG_REGION = '${props.authRegion}'
# RS256 web-identity half: region of the asymmetric KMS signing key, so the
# mint's kms:Sign targets the right region (Lambda@Edge runs globally; the key
# is a single regional key). Empty when the feature is off.
WEB_IDENTITY_KEY_REGION = '${enableWebIdentityToken ? props.authRegion : ''}'

def get_config():
    logger.info(f'Attempting to load config from Secrets Manager')
    logger.info(f'CONFIG_SECRET_NAME: {CONFIG_SECRET_NAME}')
    logger.info(f'CONFIG_REGION: {CONFIG_REGION}')
    try:
        client = boto3.client('secretsmanager', region_name=CONFIG_REGION)
        response = client.get_secret_value(SecretId=CONFIG_SECRET_NAME)
        return json.loads(response['SecretString'])
    except Exception as e:
        logger.error(f'Failed to get secret. Name="{CONFIG_SECRET_NAME}", Region="{CONFIG_REGION}"')
        logger.error(f'Error: {str(e)}')
        raise
`;

    // Deterministic path for the Docker-fallback config volume — a random temp
    // dir here would churn the CUSTOM asset hash on every synth. See
    // deterministicConfigDir for the full explanation.
    const configPyPath = deterministicConfigDir('edge-auth', configPyContent);

    const oauthCallbackFunction = new cloudfront.experimental.EdgeFunction(this, 'OAuthCallback', {
      runtime: lambda.Runtime.PYTHON_3_11,
      handler: 'oauth-callback.lambda_handler',
      code: lambda.Code.fromAsset(path.join(__dirname, '../lambda/edge-auth'), {
        assetHash: computeAssetHash(path.join(__dirname, '../lambda/edge-auth'), configPyContent),
        assetHashType: core.AssetHashType.CUSTOM,
        bundling: {
          local: {
            tryBundle(outputDir: string): boolean {
              const bundledDepsDir = path.join(__dirname, '../lambda-bundled/edge-auth');
              const sourceDir = path.join(__dirname, '../lambda/edge-auth');

              // Copy pre-bundled dependencies
              fs.cpSync(bundledDepsDir, outputDir, { recursive: true });

              // Copy Lambda source files (overwrite any conflicts with source)
              const sourceFiles = fs.readdirSync(sourceDir);
              for (const file of sourceFiles) {
                if (file === 'requirements.txt') continue;
                const srcPath = path.join(sourceDir, file);
                const destPath = path.join(outputDir, file);
                fs.cpSync(srcPath, destPath, { recursive: true });
              }

              // Write the generated config
              fs.writeFileSync(path.join(outputDir, 'config_generated.py'), configPyContent);

              return true;
            },
          },
          // Fallback: Docker-based bundling if local bundling fails (e.g. pre-bundled deps missing)
          image: lambda.Runtime.PYTHON_3_11.bundlingImage,
          command: [
            'bash', '-c',
            'pip install -r requirements.txt -t /asset-output && ' +
            'cp -r . /asset-output && ' +
            'cp /tmp/config_generated.py /asset-output/config_generated.py',
          ],
          volumes: [
            {
              hostPath: configPyPath,
              containerPath: '/tmp/config_generated.py',
            },
          ],
        },
      }),
      timeout: core.Duration.seconds(30),
      memorySize: 128,
      role: this.lambdaEdgeRole,
    });

    const authCheckCode = this.loadAndReplaceAuthCheckCode(
      tenantId,
      authenticationDomain,
      clientId,
      redirectUri,
    );

    this.authCheckFunction = new cloudfront.Function(this, 'AuthCheck', {
      code: cloudfront.FunctionCode.fromInline(authCheckCode),
      runtime: cloudfront.FunctionRuntime.JS_2_0,
      keyValueStore: kvs,
      comment: 'verifies tokens',
    });
    this.lastCreatedFunction = this.authCheckFunction;

    // Create user info endpoint function if enabled
    if (props.enableUserInfoInjection !== false) {
      if (!props.userInfoNameFields || props.userInfoNameFields.length === 0) {
        throw new Error('userInfoNameFields must be provided when enableUserInfoInjection is true');
      }
      const userInfoCode = this.loadAndReplaceUserInfoCode(props.userInfoNameFields);
      this.userInfoFunction = new cloudfront.Function(this, 'UserInfoEndpoint', {
        code: cloudfront.FunctionCode.fromInline(userInfoCode),
        runtime: cloudfront.FunctionRuntime.JS_2_0,
        keyValueStore: kvs,
        comment: 'Returns user info JSON from JWT',
      });
      this.userInfoFunction.node.addDependency(this.authCheckFunction);
      this.lastCreatedFunction = this.userInfoFunction;
    }

    const additionalBehaviors: Record<string, cloudfront.BehaviorOptions> = {};
    let refreshRoutedToCallback = false;

    if (props.createOAuthCallback !== false) {
      // Retain old Lambda@Edge versions — CloudFront edge replicas take up to
      // several hours to drain after a version change, and CloudFormation cannot
      // delete a version that is still replicated. Retaining prevents deploy failures.
      const callbackVersion = oauthCallbackFunction.currentVersion.node.defaultChild as core.CfnResource;
      if (callbackVersion) {
        callbackVersion.applyRemovalPolicy(core.RemovalPolicy.RETAIN);
      }

      additionalBehaviors['/oauth2/callback'] = {
        origin: props.defaultBehavior.origin,
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
        ...props.additionalBehaviors?.['/oauth2/callback'],
        edgeLambdas: [{
          functionVersion: oauthCallbackFunction.currentVersion,
          eventType: cloudfront.LambdaEdgeEventType.VIEWER_REQUEST,
        }],
        // The OAuth callback response sets the session cookies (auth_session,
        // azure_token) via Set-Cookie. CloudFront strips Set-Cookie from any
        // cacheable response whose cache policy does not key on those cookies —
        // so a cacheable policy here (even maxTtl=1s) silently drops the auth
        // cookies before they reach the browser, breaking login entirely.
        // The callback must therefore be non-cacheable: CACHING_DISABLED lets
        // Set-Cookie pass straight through to the viewer. The inbound oauth_state
        // cookie is read from the request by the viewer-request Lambda@Edge and
        // does not need to be part of the cache key.
        cachePolicy: props.additionalBehaviors?.['/oauth2/callback']?.cachePolicy ?? cloudfront.CachePolicy.CACHING_DISABLED,
      };

      // RS256 web-identity half: serve the JWKS from the SAME callback
      // EdgeFunction (it dispatches the /.well-known/jwks.json path). The public
      // key is cacheable, so this behavior uses the managed caching-optimized
      // policy rather than CACHING_DISABLED.
      if (enableWebIdentityToken) {
        const jwksPath = props.jwksPath ?? '/.well-known/jwks.json';
        additionalBehaviors[jwksPath] = {
          origin: props.defaultBehavior.origin,
          viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
          edgeLambdas: [{
            functionVersion: oauthCallbackFunction.currentVersion,
            eventType: cloudfront.LambdaEdgeEventType.VIEWER_REQUEST,
          }],
          cachePolicy: cloudfront.CachePolicy.CACHING_OPTIMIZED,
        };
        // OIDC discovery document — sts:AssumeRoleWithWebIdentity GETs this to
        // find the issuer's jwks_uri before validating the token. Routed to the
        // same EdgeFunction (it dispatches /.well-known/openid-configuration);
        // cacheable like the JWKS.
        additionalBehaviors['/.well-known/openid-configuration'] = {
          origin: props.defaultBehavior.origin,
          viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
          edgeLambdas: [{
            functionVersion: oauthCallbackFunction.currentVersion,
            eventType: cloudfront.LambdaEdgeEventType.VIEWER_REQUEST,
          }],
          cachePolicy: cloudfront.CachePolicy.CACHING_OPTIMIZED,
        };
        // Scope SWITCH / re-mint (#195 §5.7). The same EdgeFunction dispatches
        // /oauth2/switch: it reuses the operator's existing session cookie,
        // re-runs the resolver hook for the requested scope, and re-mints the
        // session + web_identity cookies. Must be NON-cacheable (it reads the
        // request cookies and emits Set-Cookie) — CACHING_DISABLED, like the
        // OAuth callback, so Set-Cookie reaches the viewer and the per-request
        // cookies are never served from cache.
        additionalBehaviors['/oauth2/switch'] = {
          origin: props.defaultBehavior.origin,
          viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
          edgeLambdas: [{
            functionVersion: oauthCallbackFunction.currentVersion,
            eventType: cloudfront.LambdaEdgeEventType.VIEWER_REQUEST,
          }],
          cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
        };
        // Silent refresh with the two-token model: the SAME EdgeFunction handles
        // /oauth2/refresh, so the session AND the RS256 web_identity cookie are
        // re-minted through the one path that holds kms:Sign. The standalone
        // refresh Lambda below only renews the HMAC session and would leave the
        // web_identity cookie expired, so it is not deployed in this mode.
        if (this.enableRefreshEndpoint) {
          additionalBehaviors['/oauth2/refresh'] = {
            origin: props.defaultBehavior.origin,
            viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
            edgeLambdas: [{
              functionVersion: oauthCallbackFunction.currentVersion,
              eventType: cloudfront.LambdaEdgeEventType.VIEWER_REQUEST,
            }],
            cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
          };
          refreshRoutedToCallback = true;
        }
      }
    }

    // Deploy Refresh Lambda when enableRefreshEndpoint is true (HMAC-only mode)
    if (this.enableRefreshEndpoint && !refreshRoutedToCallback) {
      const refreshFunction = new cloudfront.experimental.EdgeFunction(this, 'RefreshEndpoint', {
        runtime: lambda.Runtime.PYTHON_3_11,
        handler: 'index.lambda_handler',
        code: lambda.Code.fromAsset(path.join(__dirname, '../lambda/refresh'), {
          assetHash: computeAssetHash(path.join(__dirname, '../lambda/refresh'), configPyContent),
          assetHashType: core.AssetHashType.CUSTOM,
          bundling: {
            local: {
              tryBundle(outputDir: string): boolean {
                const sourceDir = path.join(__dirname, '../lambda/refresh');
                const sourceFiles = fs.readdirSync(sourceDir);
                for (const file of sourceFiles) {
                  if (file === 'requirements.txt') continue;
                  fs.cpSync(path.join(sourceDir, file), path.join(outputDir, file), { recursive: true });
                }
                fs.writeFileSync(path.join(outputDir, 'config_generated.py'), configPyContent);
                return true;
              },
            },
            image: lambda.Runtime.PYTHON_3_11.bundlingImage,
            command: ['bash', '-c', 'cp -r . /asset-output && cp /tmp/config_generated.py /asset-output/config_generated.py'],
            volumes: [{ hostPath: configPyPath, containerPath: '/tmp/config_generated.py' }],
          },
        }),
        timeout: core.Duration.seconds(30),
        memorySize: 128,
        role: this.lambdaEdgeRole,
      });

      const refreshVersion = refreshFunction.currentVersion.node.defaultChild as core.CfnResource;
      if (refreshVersion) {
        refreshVersion.applyRemovalPolicy(core.RemovalPolicy.RETAIN);
      }

      additionalBehaviors['/oauth2/refresh'] = {
        origin: props.defaultBehavior.origin,
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
        edgeLambdas: [{
          functionVersion: refreshFunction.currentVersion,
          eventType: cloudfront.LambdaEdgeEventType.VIEWER_REQUEST,
        }],
        cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
      };
    }

    // Deploy Logout Lambda when enableLogoutEndpoint is true
    if (props.enableLogoutEndpoint) {
      // Logout Lambda needs KVS ARN for session revocation — baked into its config
      const logoutConfigPyContent = `# Generated configuration for Logout Lambda
import json
import boto3
import logging

logger = logging.getLogger()

CONFIG_SECRET_NAME = '${props.authConfigSecretName ?? `cloudfront-auth-config-${props.domainNames[0]}`}'
CONFIG_REGION = '${props.authRegion}'
KVS_ARN = '${kvsArn}'

def get_config():
    logger.info(f'Loading config from Secrets Manager: {CONFIG_SECRET_NAME} in {CONFIG_REGION}')
    try:
        client = boto3.client('secretsmanager', region_name=CONFIG_REGION)
        response = client.get_secret_value(SecretId=CONFIG_SECRET_NAME)
        config = json.loads(response['SecretString'])
        config['kvs_arn'] = KVS_ARN
        return config
    except Exception as e:
        logger.error(f'Failed to get secret: {e}')
        raise
`;

      const logoutFunction = new cloudfront.experimental.EdgeFunction(this, 'LogoutEndpoint', {
        runtime: lambda.Runtime.PYTHON_3_11,
        handler: 'index.lambda_handler',
        code: lambda.Code.fromAsset(path.join(__dirname, '../lambda/logout'), {
          assetHash: computeAssetHash(path.join(__dirname, '../lambda/logout'), logoutConfigPyContent),
          assetHashType: core.AssetHashType.CUSTOM,
          bundling: {
            local: {
              tryBundle(outputDir: string): boolean {
                const sourceDir = path.join(__dirname, '../lambda/logout');
                const sourceFiles = fs.readdirSync(sourceDir);
                for (const file of sourceFiles) {
                  if (file === 'requirements.txt') continue;
                  fs.cpSync(path.join(sourceDir, file), path.join(outputDir, file), { recursive: true });
                }
                fs.writeFileSync(path.join(outputDir, 'config_generated.py'), logoutConfigPyContent);
                return true;
              },
            },
            image: lambda.Runtime.PYTHON_3_11.bundlingImage,
            command: ['bash', '-c', 'cp -r . /asset-output && cp /tmp/config_generated.py /asset-output/config_generated.py'],
            volumes: [{ hostPath: configPyPath, containerPath: '/tmp/config_generated.py' }],
          },
        }),
        timeout: core.Duration.seconds(30),
        memorySize: 128,
        role: this.lambdaEdgeRole,
      });

      const logoutVersion = logoutFunction.currentVersion.node.defaultChild as core.CfnResource;
      if (logoutVersion) {
        logoutVersion.applyRemovalPolicy(core.RemovalPolicy.RETAIN);
      }

      additionalBehaviors['/oauth2/logout'] = {
        origin: props.defaultBehavior.origin,
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
        edgeLambdas: [{
          functionVersion: logoutFunction.currentVersion,
          eventType: cloudfront.LambdaEdgeEventType.VIEWER_REQUEST,
        }],
        cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
      };
    }

    if (props.additionalBehaviors) {
      Object.entries(props.additionalBehaviors).forEach(([pathPattern, behavior]) => {
        if (pathPattern !== '/oauth2/callback') {
          additionalBehaviors[pathPattern] = behavior;
        }
      });
    }

    // Origin request policy that forwards CloudFront-Viewer-TLS header (required for REQUIRE_TLS_13)
    this.tlsOriginRequestPolicy = new cloudfront.OriginRequestPolicy(this, 'TlsOriginRequestPolicy', {
      headerBehavior: cloudfront.OriginRequestHeaderBehavior.allowList('CloudFront-Viewer-TLS'),
      cookieBehavior: cloudfront.OriginRequestCookieBehavior.none(),
      queryStringBehavior: cloudfront.OriginRequestQueryStringBehavior.none(),
    });

    // Initialize function composer
    this.functionComposer = new FunctionComposer();
    this.composedFunctions = new Map();

    // Access logging
    let logBucket: s3.IBucket | undefined;
    if (props.enableAccessLogging) {
      if (props.accessLogBucket) {
        logBucket = props.accessLogBucket;
      } else {
        logBucket = new s3.Bucket(this, 'AccessLogBucket', {
          blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
          encryption: s3.BucketEncryption.S3_MANAGED,
          enforceSSL: true,
          objectOwnership: s3.ObjectOwnership.BUCKET_OWNER_PREFERRED,
          removalPolicy: core.RemovalPolicy.RETAIN,
          lifecycleRules: [
            {
              transitions: [
                {
                  storageClass: s3.StorageClass.INFREQUENT_ACCESS,
                  transitionAfter: core.Duration.days(props.accessLogTransitionDays ?? 30),
                },
              ],
              expiration: core.Duration.days(props.accessLogExpirationDays ?? 365),
            },
          ],
        });
      }
      this.accessLogBucket = logBucket;
    }

    this.distribution = new cloudfront.Distribution(this, 'Distribution', {
      httpVersion: cloudfront.HttpVersion.HTTP2_AND_3,
      minimumProtocolVersion: cloudfront.SecurityPolicyProtocol.TLS_V1_2_2025,
      defaultBehavior: (() => {
        const defaultBuilt = this.buildFunctionAssociations(props.defaultExtensions, props.defaultExtensionConfig);
        return {
          ...props.defaultBehavior,
          functionAssociations: this.mergeFunctionAssociations(defaultBuilt?.functionAssociations, props.defaultBehavior.functionAssociations),
          originRequestPolicy: defaultBuilt?.originRequestPolicy,
        };
      })(),
      additionalBehaviors: additionalBehaviors,
      domainNames: props.domainNames,
      certificate: props.certificate,
      webAclId: props.webAclId,
      logBucket: logBucket,
      logFilePrefix: props.enableAccessLogging ? (props.accessLogPrefix ?? 'cdn-logs/') : undefined,
      defaultRootObject: props.defaultRootObject ?? 'index.html',
      errorResponses: props.enableErrorResponses ? [
        {
          httpStatus: 403,
          responseHttpStatus: 200,
          responsePagePath: props.errorResponsePagePath ?? '/error.html',
          ttl: core.Duration.minutes(5),
        },
        {
          httpStatus: 404,
          responseHttpStatus: 200,
          responsePagePath: props.errorResponsePagePath ?? '/error.html',
          ttl: core.Duration.minutes(5),
        },
        {
          httpStatus: 500,
          responseHttpStatus: 200,
          responsePagePath: props.errorResponsePagePath ?? '/error.html',
          ttl: core.Duration.seconds(10),
        },
        {
          httpStatus: 502,
          responseHttpStatus: 200,
          responsePagePath: props.errorResponsePagePath ?? '/error.html',
          ttl: core.Duration.seconds(10),
        },
        {
          httpStatus: 503,
          responseHttpStatus: 200,
          responsePagePath: props.errorResponsePagePath ?? '/error.html',
          ttl: core.Duration.seconds(10),
        },
        {
          httpStatus: 504,
          responseHttpStatus: 200,
          responsePagePath: props.errorResponsePagePath ?? '/error.html',
          ttl: core.Duration.seconds(10),
        },
      ] : [],
    });

    // Add /userinfo behavior if user info endpoint is enabled
    if (this.userInfoFunction) {
      this.distribution.addBehavior('/userinfo', props.defaultBehavior.origin, {
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
        functionAssociations: [
          {
            function: this.userInfoFunction,
            eventType: cloudfront.FunctionEventType.VIEWER_REQUEST,
          },
        ],
        cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
      });
    }
  }

  public addBehavior(
    pathPattern: string,
    origin: cloudfront.IOrigin,
    options: AddBehaviorOptions<TRole> | cloudfront.BehaviorOptions = {},
    applyAuth?: boolean,
  ): void {
    // Support legacy signature: addBehavior(path, behaviorOptions, applyAuth)
    if ('origin' in options || 'viewerProtocolPolicy' in options) {
      const behaviorOptions = options as cloudfront.BehaviorOptions;
      const shouldApplyAuth = applyAuth !== false;

      if (shouldApplyAuth) {
        const functionAssociations: cloudfront.FunctionAssociation[] = [
          ...(behaviorOptions.functionAssociations || []),
          {
            function: this.authCheckFunction,
            eventType: cloudfront.FunctionEventType.VIEWER_REQUEST,
          },
        ];
        this.distribution.addBehavior(pathPattern, origin, {
          ...behaviorOptions,
          functionAssociations: functionAssociations,
        });
      } else {
        this.distribution.addBehavior(pathPattern, origin, behaviorOptions);
      }
      return;
    }

    // New signature: addBehavior(path, origin, AddBehaviorOptions)
    const addBehaviorOptions = options as AddBehaviorOptions<TRole>;

    const built = this.buildFunctionAssociations(
      addBehaviorOptions.extensions,
      addBehaviorOptions.extensionConfig,
    );

    this.distribution.addBehavior(pathPattern, origin, {
      ...addBehaviorOptions.behaviorOptions,
      functionAssociations: this.mergeFunctionAssociations(built?.functionAssociations, addBehaviorOptions.behaviorOptions?.functionAssociations),
      originRequestPolicy: built?.originRequestPolicy ?? addBehaviorOptions.behaviorOptions?.originRequestPolicy,
    });
  }

  /**
   * Merge two sets of function associations, enforcing CloudFront's rule of one
   * function per event type per behaviour. The construct never inspects or
   * composes a consumer's function — combining two functions on the same event
   * type is the consumer's responsibility.
   */
  private mergeFunctionAssociations(
    a?: cloudfront.FunctionAssociation[],
    b?: cloudfront.FunctionAssociation[],
  ): cloudfront.FunctionAssociation[] | undefined {
    const all = [...(a ?? []), ...(b ?? [])];
    if (all.length === 0) {
      return undefined;
    }
    const seen = new Set<cloudfront.FunctionEventType>();
    for (const fa of all) {
      if (seen.has(fa.eventType)) {
        throw new Error(
          `CloudFront allows only one function per event type per behaviour, but two '${fa.eventType}' ` +
          'functions were supplied (e.g. REQUIRE_AUTH plus your own function). Keep auth and your other ' +
          'function on separate path behaviours, or combine them into a single function yourself.',
        );
      }
      seen.add(fa.eventType);
    }
    return all;
  }

  private buildFunctionAssociations(
    extensions?: Extension[],
    config?: ExtensionConfig<TRole>,
  ): { functionAssociations: cloudfront.FunctionAssociation[]; originRequestPolicy?: cloudfront.OriginRequestPolicy } | undefined {
    if (!extensions || extensions.length === 0) {
      return undefined;
    }

    // Generate cache key for this combination of extensions + config
    const cacheKey = this.generateFunctionCacheKey(extensions, config);

    // Check if we already created this function
    let func = this.composedFunctions.get(cacheKey);
    if (!func) {
      // Generate combined function code with Azure AD configuration
      const code = this.functionComposer.compose(extensions, config, {
        tenantId: this.tenantId,
        authenticationDomain: this.authenticationDomain,
        clientId: this.clientId,
        redirectUri: this.redirectUri,
        cookieDomain: this.cookieDomain,
        requireMfa: this.requireMfa,
        enableHeaderInjection: this.enableHeaderInjection,
        headerInjectionClaims: this.headerInjectionClaims,
        enableRefresh: this.enableRefreshEndpoint,
      });

      // Create CloudFront Function
      const functionId = this.generateFunctionId(extensions, config);

      // Add KVS if auth extension is included
      const functionProps = extensions.includes(Extension.REQUIRE_AUTH)
        ? {
          code: cloudfront.FunctionCode.fromInline(code),
          runtime: cloudfront.FunctionRuntime.JS_2_0,
          comment: `Combined: ${extensions.join(', ')}`,
          keyValueStore: this.kvs,
        }
        : {
          code: cloudfront.FunctionCode.fromInline(code),
          runtime: cloudfront.FunctionRuntime.JS_2_0,
          comment: `Combined: ${extensions.join(', ')}`,
        };

      func = new cloudfront.Function(this, functionId, functionProps);

      if (this.lastCreatedFunction) {
        func.node.addDependency(this.lastCreatedFunction);
      }
      this.lastCreatedFunction = func;

      this.composedFunctions.set(cacheKey, func);
    }

    const result: { functionAssociations: cloudfront.FunctionAssociation[]; originRequestPolicy?: cloudfront.OriginRequestPolicy } = {
      functionAssociations: [{
        function: func,
        eventType: cloudfront.FunctionEventType.VIEWER_REQUEST,
      }],
    };

    if (extensions.includes(Extension.REQUIRE_TLS_13)) {
      result.originRequestPolicy = this.tlsOriginRequestPolicy;
    }

    return result;
  }

  private generateFunctionCacheKey(extensions: Extension[], config?: ExtensionConfig<TRole>): string {
    const parts = [extensions.sort().join(',')];
    if (config?.requiredRoles) {
      parts.push([...config.requiredRoles].sort().join(','));
    }
    if (config?.roleMatchMode && config.roleMatchMode !== RoleMatchMode.OR) {
      parts.push(config.roleMatchMode);
    }
    return parts.join('|');
  }

  private generateFunctionId(extensions: Extension[], config?: ExtensionConfig<TRole>): string {
    const extensionPart = extensions.map(e => e.replace('REQUIRE_', '')).join('');
    if (config?.requiredRoles && config.requiredRoles.length > 0) {
      const roleHash = config.requiredRoles.join('').replace(/[^a-zA-Z0-9]/g, '').substring(0, 8);
      const modePart = config.roleMatchMode && config.roleMatchMode !== RoleMatchMode.OR ? config.roleMatchMode : '';
      return `ComposedFunction${extensionPart}${roleHash}${modePart}`;
    }
    return `ComposedFunction${extensionPart}`;
  }

  private determineRedirectUri(redirectUri?: string, domainNames?: string[]): string {
    if (redirectUri) {
      return redirectUri;
    }
    if (!domainNames || domainNames.length === 0) {
      throw new Error('Either redirectUri or domainNames must be provided');
    }
    return `https://${domainNames[0]}/oauth2/callback`;
  }

  private loadAndReplaceAuthCheckCode(tenantId: string, authenticationDomain: string, clientId: string, redirectUri: string): string {
    const codePath = path.join(__dirname, '../cloudfront-functions/auth-check.js');
    let code = fs.readFileSync(codePath, 'utf-8');
    code = code.replace('TENANT_ID_PLACEHOLDER', tenantId);
    code = code.replace('AUTHENTICATION_DOMAIN_PLACEHOLDER', authenticationDomain);
    code = code.replace('CLIENT_ID_PLACEHOLDER', clientId);
    code = code.replace('REDIRECT_URI_PLACEHOLDER', redirectUri);
    code = code.replace('COOKIE_DOMAIN_PLACEHOLDER', this.cookieDomain);
    code = code.replace(/ENABLE_HEADER_INJECTION_PLACEHOLDER/g, String(this.enableHeaderInjection));
    if (this.enableHeaderInjection && Object.keys(this.headerInjectionClaims).length > 0) {
      code = code.replace(/HEADER_INJECTION_MAP_PLACEHOLDER/g, JSON.stringify(this.headerInjectionClaims));
      code = code.replace(/HEADER_INJECTION_KEYS_PLACEHOLDER/g, JSON.stringify(Object.keys(this.headerInjectionClaims)));
    } else {
      code = code.replace(/HEADER_INJECTION_MAP_PLACEHOLDER/g, '{}');
      code = code.replace(/HEADER_INJECTION_KEYS_PLACEHOLDER/g, '[]');
    }
    code = code.replace(/ENABLE_REFRESH_PLACEHOLDER/g, String(this.enableRefreshEndpoint));

    // Minify to stay under CloudFront's 10KB function-size limit. terser cannot
    // parse the ES `import` in script mode, and CloudFront needs the import,
    // `var crypto = require('crypto')`, and `const kvsHandle = cf.kvs()` at the
    // top level, so extract that preamble, minify the body, and prepend it back —
    // the same shape FunctionComposer.compose() uses.
    const cfImport = "import cf from 'cloudfront';\n";
    const cryptoRequire = "var crypto = require('crypto');\n";
    const kvsDecl = 'const kvsHandle = cf.kvs();\n';
    const body = code
      .replace(/import cf from 'cloudfront';\s*/g, '')
      .replace(/var crypto = require\('crypto'\);\s*/g, '')
      .replace(/const kvsHandle = cf\.kvs\(\);\s*/g, '');
    return cfImport + cryptoRequire + kvsDecl + minifyFunctionCode(body);
  }

  private loadAndReplaceUserInfoCode(nameFields: string[]): string {
    const codePath = path.join(__dirname, '../cloudfront-functions/userinfo-endpoint.js');
    let code = fs.readFileSync(codePath, 'utf-8');

    // Replace the nameFields array with the provided fields
    const nameFieldsJson = JSON.stringify(nameFields);
    code = code.replace(
      "var nameFields = ['key1', 'key2', 'key3'];",
      `var nameFields = ${nameFieldsJson};`,
    );

    return code;
  }
}
