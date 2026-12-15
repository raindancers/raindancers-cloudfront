import { spawnSync } from 'child_process';
import * as path from 'path';

/**
 * #80: the refresh and logout viewer-request Lambda@Edge handlers must answer in the
 * shape CloudFront accepts, or every request gets 502. The handlers are Python, so the
 * checks live in `test/lambda-py/test_edge_response_shape.py` (stdlib `unittest`, boto3
 * stubbed). This test runs them as part of the jest suite, so the build fails if they do.
 */
describe('Lambda@Edge refresh and logout response shape (#80)', () => {
  test('every branch returns status as a string and headers as key/value lists', () => {
    const result = spawnSync(
      'python3',
      ['-m', 'unittest', 'discover', '-s', path.join(__dirname, 'lambda-py'), '-p', 'test_*.py'],
      // No __pycache__ in the handler folders: they are bundled as Lambda assets.
      { encoding: 'utf-8', env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' } },
    );
    if (result.error) {
      throw result.error;
    }
    // unittest writes its summary to stderr.
    expect(result.stderr).toMatch(/Ran \d+ tests/);
    expect(result.status).toBe(0);
  });
});
