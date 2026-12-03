export type SshDecisionAction = 'approve' | 'reject' | 'request-info';
export const SSH_DECISION_REASON_MAX_LENGTH = 1000;

const approvalDefaults = new Set([
  'đã kiểm tra hồ sơ, gvhd và tài nguyên hợp lệ',
  'đã kiểm tra và phê duyệt cấp phát',
  'đã phê duyệt cấp tài nguyên mặc định'
]);

/** Validate without modifying the Admin's text sent to the backend. */
export function validateSshDecisionReason(
  action: SshDecisionAction,
  reason: string
): string | null {
  const length = Array.from(reason).length;
  if (length > SSH_DECISION_REASON_MAX_LENGTH) {
    return `Lý do vượt quá ${SSH_DECISION_REASON_MAX_LENGTH} ký tự (hiện tại ${length} ký tự). Vui lòng điều chỉnh trước khi gửi.`;
  }
  if (action === 'reject' || action === 'request-info') {
    if (Array.from(reason.trim()).length < 5) {
      return action === 'reject'
        ? 'Vui lòng nhập lý do từ chối cụ thể (tối thiểu 5 ký tự) cho sinh viên'
        : 'Vui lòng nhập nội dung cần bổ sung cụ thể (tối thiểu 5 ký tự) cho sinh viên';
    }
    const normalized = reason
      .trim()
      .replace(/[.!?\s]+$/g, '')
      .replace(/\s+/g, ' ')
      .toLowerCase();
    if (approvalDefaults.has(normalized)) {
      return 'Không được sử dụng nội dung mặc định phê duyệt làm lý do từ chối hoặc yêu cầu bổ sung';
    }
  }
  return null;
}
