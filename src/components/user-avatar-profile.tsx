import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';

interface UserAvatarProfileProps {
  className?: string;
  showInfo?: boolean;
  user: {
    imageUrl?: string;
    fullName?: string | null;
    username?: string;
    emailAddresses: Array<{ emailAddress: string }>;
  } | null;
}

export function getAvatarInitials(fullName?: string | null, username?: string): string {
  const uname = String(username || '')
    .replace(/^@+/, '')
    .trim();
  const raw = String(fullName || '')
    .replace(/^@+/, '')
    .trim();
  const low = raw.toLowerCase();
  if (
    uname.toLowerCase() === 'admin' ||
    low === 'administrator' ||
    low === 'quản trị viên labops'
  ) {
    return 'AD';
  }
  const source = raw && !low.startsWith('đang tải') && low !== 'người dùng labops' ? raw : uname;
  if (!source) return 'CN';
  const words = source
    .replace(/\([^)]*\)/g, ' ')
    .split(/\s+/)
    .filter((w) => /[a-zA-Z0-9\p{L}]/u.test(w));
  if (words.length >= 2) {
    const first = words[0][0] || '';
    const last = words[words.length - 1][0] || '';
    const pair = `${first}${last}`.toUpperCase();
    if (pair.length === 2) return pair;
  }
  const compact = source.replace(/[^a-zA-Z0-9\p{L}]/gu, '');
  return (compact.slice(0, 2) || 'CN').toUpperCase();
}

export function UserAvatarProfile({ className, showInfo = false, user }: UserAvatarProfileProps) {
  const initials = getAvatarInitials(user?.fullName, user?.username);
  return (
    <div className='flex items-center gap-2'>
      <Avatar className={className}>
        <AvatarImage src={user?.imageUrl || ''} alt={user?.fullName || ''} />
        <AvatarFallback className='rounded-lg'>{initials}</AvatarFallback>
      </Avatar>

      {showInfo && (
        <div className='grid flex-1 text-left text-sm leading-tight'>
          <span className='truncate font-semibold'>{user?.fullName || ''}</span>
          <span className='truncate text-xs'>
            {user?.emailAddresses?.[0]?.emailAddress || (user?.username ? `@${user.username}` : '')}
          </span>
        </div>
      )}
    </div>
  );
}
