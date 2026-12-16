import * as core from 'aws-cdk-lib';
import { Template } from 'aws-cdk-lib/assertions';
import * as kms from 'aws-cdk-lib/aws-kms';
import { AuditLogArchive, AuditLogArchiveProps } from '../src/cloudfront/logging/auditLogArchive';

function synth(extra: Partial<AuditLogArchiveProps> = {}): Template {
  const app = new core.App();
  const stack = new core.Stack(app, 'ArchiveStack', { env: { account: '123456789012', region: 'eu-west-2' } });
  new AuditLogArchive(stack, 'Archive', {
    logGroupNames: ['/aws/lambda/example'],
    kmsKey: new kms.Key(stack, 'Key'),
    ...extra,
  });
  return Template.fromStack(stack);
}

function bucket(t: Template): Record<string, any> {
  const buckets = Object.values(t.findResources('AWS::S3::Bucket'));
  expect(buckets).toHaveLength(1);
  return buckets[0].Properties;
}

describe('AuditLogArchive tamper evidence', () => {
  test('default props: no versioning, no lock, one lifecycle rule', () => {
    const props = bucket(synth());
    expect(props.VersioningConfiguration).toBeUndefined();
    expect(props.ObjectLockEnabled).toBeUndefined();
    expect(props.ObjectLockConfiguration).toBeUndefined();
    expect(props.LifecycleConfiguration.Rules).toHaveLength(1);
    expect(props.LifecycleConfiguration.Rules[0]).toMatchObject({ Id: 'delete-old-logs', ExpirationInDays: 365 });
  });

  test('versioned: versioning on, noncurrent versions expire, no lock', () => {
    const props = bucket(synth({ versioned: true, archiveRetentionDays: 400 }));
    expect(props.VersioningConfiguration).toEqual({ Status: 'Enabled' });
    expect(props.ObjectLockEnabled).toBeUndefined();
    expect(props.LifecycleConfiguration.Rules).toEqual(expect.arrayContaining([
      expect.objectContaining({ Id: 'delete-old-logs', ExpirationInDays: 400 }),
      expect.objectContaining({ Id: 'expire-old-versions', NoncurrentVersionExpiration: { NoncurrentDays: 400 } }),
    ]));
  });

  test('objectLock: lock on with default retention, implies versioning', () => {
    const props = bucket(synth({ objectLock: { mode: 'COMPLIANCE', days: 90 } }));
    expect(props.ObjectLockEnabled).toBe(true);
    expect(props.ObjectLockConfiguration.Rule.DefaultRetention).toEqual({ Mode: 'COMPLIANCE', Days: 90 });
    expect(props.VersioningConfiguration).toEqual({ Status: 'Enabled' });
  });

  test('objectLock GOVERNANCE mode is passed through', () => {
    const props = bucket(synth({ objectLock: { mode: 'GOVERNANCE', days: 30 } }));
    expect(props.ObjectLockConfiguration.Rule.DefaultRetention).toEqual({ Mode: 'GOVERNANCE', Days: 30 });
  });

  test('objectLock.days longer than archiveRetentionDays fails at synth', () => {
    expect(() => synth({ archiveRetentionDays: 30, objectLock: { mode: 'COMPLIANCE', days: 31 } }))
      .toThrow(/must not be longer than archiveRetentionDays/);
  });

  test('objectLock.days equal to archiveRetentionDays is allowed', () => {
    expect(() => synth({ archiveRetentionDays: 30, objectLock: { mode: 'COMPLIANCE', days: 30 } })).not.toThrow();
  });

  test('objectLock.days below 1 fails at synth', () => {
    expect(() => synth({ objectLock: { mode: 'COMPLIANCE', days: 0 } })).toThrow(/at least 1/);
  });
});
