import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { validateSshDecisionReason } from '../features/mram/decision-reason';

describe('SSH admin decision reason', () => {
  it('requires a reason for reject and request-info', () => {
    for (const decision of ['reject', 'request-info'] as const) {
      assert.ok(validateSshDecisionReason(decision, '  \n'));
      assert.ok(
        validateSshDecisionReason(decision, 'Đã kiểm tra hồ sơ, GVHD và tài nguyên hợp lệ.')
      );
    }
    assert.equal(validateSshDecisionReason('approve', ''), null);
  });
  it('accepts full paragraphs through 1000 Unicode characters and rejects excess', () => {
    const reason = '  Dùng Colab!\n\nBổ sung GVHD; @ # 😀  ';
    assert.equal(validateSshDecisionReason('reject', reason), null);
    for (const size of [250, 300, 1000]) {
      assert.equal(validateSshDecisionReason('reject', '😀'.repeat(size)), null);
    }
    assert.ok(validateSshDecisionReason('reject', 'Đ'.repeat(1001)));
  });
});
