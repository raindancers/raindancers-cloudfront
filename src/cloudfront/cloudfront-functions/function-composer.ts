import * as fs from 'fs';
import * as path from 'path';
import { minify_sync } from 'terser';
import { Extension, ExtensionConfig, RoleMatchMode } from '../patterns/securedCloudFront';

export interface ComposerConfig {
  readonly tenantId?: string;
  /** Domain of the Azure authentication endpoints, e.g. `login.microsoftonline.com` or `<tenant-subdomain>.ciamlogin.com`. */
  readonly authenticationDomain?: string;
  readonly cognitoDomain?: string;
  readonly clientId?: string;
  readonly redirectUri?: string;
  readonly cookieDomain?: string;
  readonly requireMfa?: boolean;
  /** Enable header stripping and injection from JWT claims. @default false */
  readonly enableHeaderInjection?: boolean;
  /** Map of header name → JWT claim key. e.g. { 'x-customer-id': 'customer_id' } */
  readonly headerInjectionClaims?: Record<string, string>;
  /** Enable refresh redirect for expired-but-valid tokens. @default false */
  readonly enableRefresh?: boolean;
  /**
   * Custom-UI mode: first-party path to redirect unauthenticated users to
   * (e.g. '/login'). When set, the shared auth-check module is used with a
   * relative redirect instead of an external IdP authorize URL.
   */
  readonly loginRedirectPath?: string;
  /**
   * Consumer code to run on every request that passes the checks, just before
   * the request goes to the origin. CloudFront allows one viewer-request function
   * per behaviour, so this is how a consumer adds its own request changes (such as
   * forwarding the viewer's Host) to a behaviour the library protects.
   *
   * The source must define `function requestStep(request, event)` and return the
   * request. It runs after the auth check and claim header injection, so a header
   * it sets is not stripped by them. It does not run when a check answers with a
   * redirect or an error. It is minified with the rest and counts toward the 10KB
   * CloudFront Function limit.
   */
  readonly requestStep?: string;
}

/** The function name a {@link ComposerConfig.requestStep} source must define. */
export const REQUEST_STEP_FUNCTION = 'requestStep';

/**
 * Minify CloudFront Function source with terser.
 *
 * CloudFront Functions have a hard 10KB code-size limit. Both the composed
 * (multi-module) path and the standalone auth-check path must minify, using
 * the SAME options, so a function that fits in one path fits in the other.
 *
 * `minify_sync` throws on a parse error and, in its documented failure mode,
 * can return `{ error }` with no `code`. An earlier `minified.code || assembled`
 * fallback caught that second case and silently shipped the UN-minified source,
 * which is how an 11KB function reached CloudFront and 413'd at deploy. This
 * helper never falls back: a thrown error propagates, and a missing `code` is
 * turned into a thrown error too — a minify failure is always a build error.
 *
 * The `reserved` names are the CloudFront-required top-level identifiers that
 * must survive mangling.
 */
export function minifyFunctionCode(source: string): string {
  const result = minify_sync(source, {
    compress: {
      dead_code: true,
      drop_console: false,
      passes: 2,
    },
    mangle: {
      reserved: ['handler', 'event', 'kvsHandle', 'requestStep'],
    },
    format: {
      comments: false,
    },
  });

  // `minify_sync` returns `{ error }` (not typed by @types/terser) instead of
  // throwing; `code` is undefined on failure. Treat a missing `code` as the
  // failure signal and surface the runtime error if terser attached one.
  if (result.code === undefined) {
    const err = (result as { error?: Error }).error;
    throw new Error(`CloudFront Function minification failed: ${err ?? 'terser produced no output'}`);
  }

  return result.code;
}

/**
 * Generates a combined CloudFront Function from modular check functions
 * based on requested extensions
 */
export class FunctionComposer {
  private readonly modulesDir: string;

  constructor() {
    this.modulesDir = path.join(__dirname, 'modules');
  }

  /**
   * Generate combined function code based on requested extensions
   */
  public compose(extensions: Extension[], config?: ExtensionConfig, composerConfig?: ComposerConfig): string {
    const parts: string[] = [];

    // Always include shared utilities
    parts.push(this.loadModule('shared-utils.js'));

    // Include required check modules
    const checks: string[] = [];

    if (extensions.includes(Extension.REWRITE_TO_INDEX_HTML)) {
      parts.push(this.loadModule('url-rewrite.js'));
      checks.push('rewrite');
    }

    if (extensions.includes(Extension.REQUIRE_TLS_13)) {
      parts.push(this.loadModule('tls-check.js'));
      checks.push('tls');
    }

    if (extensions.includes(Extension.REQUIRE_AUTH)) {
      // Custom-UI mode uses the shared auth-check module (header injection +
      // refresh capable) with a first-party /login redirect, even though the
      // identity provider is Cognito.
      const isCustomUi = composerConfig?.loginRedirectPath !== undefined && composerConfig.loginRedirectPath !== '';
      const isCognito = composerConfig?.cognitoDomain !== undefined && !isCustomUi;
      let authModule = this.loadModule(isCognito ? 'cognito-auth-check.js' : 'auth-check.js');
      if (composerConfig) {
        if (composerConfig.cognitoDomain) {
          authModule = authModule.replace(/COGNITO_DOMAIN_PLACEHOLDER/g, composerConfig.cognitoDomain);
        }
        if (composerConfig.tenantId) {
          authModule = authModule.replace(/TENANT_ID_PLACEHOLDER/g, composerConfig.tenantId);
        }
        authModule = authModule.replace(/AUTHENTICATION_DOMAIN_PLACEHOLDER/g, composerConfig.authenticationDomain ?? 'login.microsoftonline.com');
        if (composerConfig.clientId) {
          authModule = authModule.replace(/CLIENT_ID_PLACEHOLDER/g, composerConfig.clientId);
        }
        if (composerConfig.redirectUri) {
          authModule = authModule.replace(/REDIRECT_URI_PLACEHOLDER/g, composerConfig.redirectUri);
        }
        if (composerConfig.cookieDomain !== undefined) {
          authModule = authModule.replace(/COOKIE_DOMAIN_PLACEHOLDER/g, composerConfig.cookieDomain);
        }

        // Header injection placeholders
        const enableHeaderInjection = composerConfig.enableHeaderInjection ?? false;
        authModule = authModule.replace(/ENABLE_HEADER_INJECTION_PLACEHOLDER/g, String(enableHeaderInjection));

        if (enableHeaderInjection && composerConfig.headerInjectionClaims) {
          const map = composerConfig.headerInjectionClaims;
          authModule = authModule.replace(/HEADER_INJECTION_MAP_PLACEHOLDER/g, JSON.stringify(map));
          authModule = authModule.replace(/HEADER_INJECTION_KEYS_PLACEHOLDER/g, JSON.stringify(Object.keys(map)));
        } else {
          authModule = authModule.replace(/HEADER_INJECTION_MAP_PLACEHOLDER/g, '{}');
          authModule = authModule.replace(/HEADER_INJECTION_KEYS_PLACEHOLDER/g, '[]');
        }

        // Refresh redirect placeholder
        const enableRefresh = composerConfig.enableRefresh ?? false;
        authModule = authModule.replace(/ENABLE_REFRESH_PLACEHOLDER/g, String(enableRefresh));

        // Custom-UI login-redirect placeholder (empty string => IdP-redirect mode)
        authModule = authModule.replace(/LOGIN_REDIRECT_PATH_PLACEHOLDER/g, composerConfig.loginRedirectPath ?? '');
      }
      parts.push(authModule);
      checks.push('auth');
    }

    // Consumer request step, called by the handler once every check has passed.
    if (composerConfig?.requestStep !== undefined) {
      if (!new RegExp(`function\\s+${REQUEST_STEP_FUNCTION}\\s*\\(`).test(composerConfig.requestStep)) {
        throw new Error(`requestStep source must define function ${REQUEST_STEP_FUNCTION}(request, event)`);
      }
      parts.push(composerConfig.requestStep);
    }

    // Generate handler function
    parts.push(this.generateHandler(checks, config, composerConfig));

    let assembled = parts.join('\n\n');

    // Extract the CloudFront-specific import (terser can't parse ES module imports in script mode).
    // We'll prepend it back after minification.
    const cfImport = "import cf from 'cloudfront';\n";
    assembled = assembled.replace(/import cf from 'cloudfront';\s*/g, '');

    // Also extract `var crypto = require('crypto');` — terser handles it fine but
    // CloudFront Functions need it at the top level.
    const cryptoRequire = "var crypto = require('crypto');\n";
    assembled = assembled.replace(/var crypto = require\('crypto'\);\s*/g, '');

    // Extract KVS handle declaration (depends on cf import)
    const kvsDecl = 'const kvsHandle = cf.kvs();\n';
    assembled = assembled.replace(/const kvsHandle = cf\.kvs\(\);\s*/g, '');

    // Minify with terser to stay well under the 10KB CloudFront Function limit.
    const minified = minifyFunctionCode(assembled);

    // Prepend the CloudFront-specific preamble back
    const code = cfImport + cryptoRequire + kvsDecl + minified;
    const sizeKB = Buffer.byteLength(code, 'utf-8') / 1024;

    if (sizeKB > 10) {
      throw new Error(`CloudFront Function exceeds 10KB limit: ${sizeKB.toFixed(2)}KB (extensions: ${extensions.join(', ')})`);
    }

    return code;
  }

  private loadModule(filename: string): string {
    const filePath = path.join(this.modulesDir, filename);
    const content = fs.readFileSync(filePath, 'utf-8');

    return content
      .replace(/\/\*[\s\S]*?\*\//g, '') // block comments
      .replace(/^\s*\/\/.*$/gm, '') // line comments (whole-line only)
      .replace(/^\s*\n/gm, '') // blank lines
      .replace(/function handler\(event\) \{[\s\S]*?\n\}/g, '')
      .replace(/async function handler\(event\) \{[\s\S]*?\n\}/g, '');
  }

  private generateHandler(checks: string[], config?: ExtensionConfig, composerConfig?: ComposerConfig): string {
    const hasAuth = checks.includes('auth');
    const requireMfa = composerConfig?.requireMfa ?? false;
    const lines: string[] = [
      '// Generated handler function',
      hasAuth ? 'async function handler(event) {' : 'function handler(event) {',
      '  var decodedPayload = null;',
      '',
    ];

    // Add TLS check
    if (checks.includes('tls')) {
      lines.push(
        '  // TLS 1.3 enforcement',
        '  var tlsResult = checkTLS(event);',
        '  if (tlsResult) return tlsResult;',
        '',
      );
    }

    // Add auth check (with optional role checking built-in)
    if (hasAuth) {
      const requiredRoles = config?.requiredRoles ? config.requiredRoles : [];
      const matchMode = config?.roleMatchMode || RoleMatchMode.OR;
      const rolesJson = JSON.stringify(requiredRoles);

      lines.push(
        '  // Authentication check',
        `  var requiredRoles = ${rolesJson};`,
        `  var matchMode = '${matchMode}';`,
        '  var authResult = await checkAuth(event, decodedPayload, requiredRoles, matchMode);',
        '  if (!authResult.pass) return authResult.response;',
        '  decodedPayload = authResult.payload;',
        '',
        '  // Inject Azure AD JWT for AssumeRoleWithWebIdentity (Azure only)',
        '  if (typeof injectAzureToken === \'function\') {',
        '    event.request = injectAzureToken(event.request, event.request.cookies);',
        '  }',
        '',
        '  // Inject identity claims as headers for origin (when enabled)',
        '  if (typeof injectClaimsHeaders === \'function\') {',
        '    event.request = injectClaimsHeaders(event.request, decodedPayload);',
        '  }',
        '',
      );

      // MFA enforcement (defence in depth)
      if (requireMfa) {
        lines.push(
          '  // MFA enforcement',
          '  if (decodedPayload) {',
          '    var amr = decodedPayload.amr || [];',
          '    if (amr.indexOf(\'mfa\') === -1) {',
          '      return {',
          '        statusCode: 403,',
          '        statusDescription: \'Forbidden\',',
          '        body: \'Access denied: MFA required\'',
          '      };',
          '    }',
          '  }',
          '',
        );
      }
    }

    // Add URL rewrite after auth so originalPath is saved correctly
    if (checks.includes('rewrite')) {
      lines.push(
        '  rewriteToIndex(event);',
        '',
      );
    }

    lines.push('  // All checks passed');
    if (composerConfig?.requestStep !== undefined) {
      lines.push(`  event.request = ${REQUEST_STEP_FUNCTION}(event.request, event);`);
    }
    lines.push(
      '  return event.request;',
      '}',
    );

    return lines.join('\n');
  }
}
