export function Logo({ size = 30 }: { size?: number }) {
  return (
    <svg width={size} height={size} aria-label="PatchGap" viewBox="0 0 64 64">
    <defs>
    <linearGradient id="pg-s" gradientUnits="userSpaceOnUse" x1="10" y1="4" x2="54" y2="60"><stop offset="0" stopColor="#4F7CFF"/><stop offset="1" stopColor="#2B47D9"/></linearGradient>
    <linearGradient id="pg-p" gradientUnits="userSpaceOnUse" x1="13" y1="25" x2="51" y2="37"><stop offset="0" stopColor="#2DD4BF"/><stop offset="1" stopColor="#0D9488"/></linearGradient>
    <clipPath id="pg-c"><path d="M30.6 4.5a4 4 0 0 1 2.8 0L52.4 11.6A4 4 0 0 1 55 15.3V30c0 14.2-9 23.9-21.2 29.2a4.5 4.5 0 0 1-3.6 0C18 53.9 9 44.2 9 30V15.3a4 4 0 0 1 2.6-3.7Z"/></clipPath>
    </defs>
    <g clipPath="url(#pg-c)">
    <rect width="64" height="64" fill="url(#pg-s)"/>
    <path d="M34 2 28.5 16 36 24 28 38 35 46 31 62" fill="none" stroke="#FFFFFF" strokeWidth="4.2" strokeLinejoin="round"/>
    </g>
    <g transform="rotate(-35 32 31)">
    <rect x="10.5" y="22.5" width="43" height="17" rx="8.5" fill="#FFFFFF"/>
    <rect x="13" y="25" width="38" height="12" rx="6" fill="url(#pg-p)"/>
    <rect x="26" y="25" width="12" height="12" fill="#E6FFFA"/>
    <circle cx="29.6" cy="28.8" r="1.2" fill="#0D9488"/><circle cx="34.4" cy="28.8" r="1.2" fill="#0D9488"/>
    <circle cx="29.6" cy="33.2" r="1.2" fill="#0D9488"/><circle cx="34.4" cy="33.2" r="1.2" fill="#0D9488"/>
    </g>
    </svg>
  );
}
