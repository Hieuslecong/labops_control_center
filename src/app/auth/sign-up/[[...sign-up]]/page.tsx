import { Metadata } from 'next';
import SignUpViewPage from '@/features/auth/components/sign-up-view';

export const metadata: Metadata = {
  title: 'Đăng ký tài khoản',
  description: 'Đăng ký tài khoản cổng Web LabOps AIoT.'
};

export default function Page() {
  return <SignUpViewPage />;
}
