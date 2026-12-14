import * as core from 'aws-cdk-lib';
import {
  aws_cloudfront as cloudfront,
  aws_cloudfront_origins as origins,
} from 'aws-cdk-lib';
import { Template } from 'aws-cdk-lib/assertions';
import { FunctionComposer } from '../src/cloudfront/cloudfront-functions/function-composer';
import { CognitoCustomUiAuth } from '../src/cloudfront/patterns/cognito-customui-auth';
import { Extension } from '../src/cloudfront/patterns/securedCloudFront';

// A consumer change on a protected behaviour: CloudFront allows one viewer-request
// function per behaviour, so the library runs the consumer's step inside its own.
const STEP = [
  'function requestStep(request, event) {',
  '  request.headers["x-forwarded-host"] = { value: request.headers.host.value };',
  '  return request;',
  '}',
].join('\n');

function attachStack(): { stack: core.Stack; auth: CognitoCustomUiAuth } {
  const app = new core.App();
  const stack = new core.Stack(app, 'StepStack', { env: { account: '123456789012', region: 'us-east-1' } });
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
  return { stack, auth };
}

function viewerRequestCodes(stack: core.Stack): string[] {
  return Object.values(Template.fromStack(stack).findResources('AWS::CloudFront::Function'))
    .map((r: any) => r.Properties.FunctionCode as string);
}

describe('requestStep: consumer code inside the library viewer-request function', () => {
  test('the composed function calls the step after the checks pass', () => {
    const code = new FunctionComposer().compose([Extension.REQUIRE_AUTH], undefined, {
      loginRedirectPath: '/login',
      requestStep: STEP,
    });
    expect(code).toContain('function requestStep(');
    expect(code).toMatch(/event\.request\s*=\s*requestStep\(event\.request,\s*event\)/);
    // The step runs after the auth check, so an unauthenticated request is answered first.
    expect(code.indexOf('checkAuth(')).toBeGreaterThan(-1);
    expect(code.lastIndexOf('requestStep(event.request')).toBeGreaterThan(code.lastIndexOf('checkAuth('));
  });

  test('without a step, the composed code is the same as before', () => {
    const composer = new FunctionComposer();
    const plain = composer.compose([Extension.REQUIRE_AUTH], undefined, { loginRedirectPath: '/login' });
    expect(plain).not.toContain('requestStep');
  });

  test('a step that does not define requestStep is refused', () => {
    expect(() => new FunctionComposer().compose([Extension.REQUIRE_AUTH], undefined, {
      loginRedirectPath: '/login',
      requestStep: 'function other(request) { return request; }',
    })).toThrow(/must define function requestStep/);
  });

  test('protect() with a step attaches one viewer-request function that holds the step', () => {
    const { stack, auth } = attachStack();
    auth.protect('/account/*', new origins.HttpOrigin('origin.example.com'), { requestStep: STEP });
    expect(viewerRequestCodes(stack).filter((c) => c.includes('requestStep('))).toHaveLength(1);
  });

  test('behaviours with the same step share one function; a different step gets its own', () => {
    const { stack, auth } = attachStack();
    const origin = new origins.HttpOrigin('origin.example.com');
    auth.protect('/a/*', origin, { requestStep: STEP });
    auth.protect('/b/*', origin, { requestStep: STEP });
    auth.protect('/c/*', origin, { requestStep: STEP.replace('x-forwarded-host', 'x-other') });
    auth.protect('/d/*', origin);
    const codes = viewerRequestCodes(stack);
    expect(codes.filter((c) => c.includes('requestStep('))).toHaveLength(2);
    expect(codes.filter((c) => c.includes('checkAuth') && !c.includes('requestStep('))).toHaveLength(1);
  });

  test('a step on a behaviour with no extensions is refused', () => {
    const { auth } = attachStack();
    expect(() => auth.addBehavior('/x/*', new origins.HttpOrigin('origin.example.com'), { requestStep: STEP }))
      .toThrow(/requestStep needs extensions/);
  });
});
