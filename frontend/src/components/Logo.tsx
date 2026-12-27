export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} aria-label="PatchGap" viewBox="0 0 64 64" fill="none">
    <defs>
    <linearGradient id="pg-l" gradientUnits="userSpaceOnUse" x1="6" y1="10" x2="24" y2="58"><stop offset="0" stopColor="#5C9DFF"/><stop offset="1" stopColor="#2A55E4"/></linearGradient>
    <linearGradient id="pg-r" gradientUnits="userSpaceOnUse" x1="40" y1="10" x2="58" y2="58"><stop offset="0" stopColor="#8C80FF"/><stop offset="1" stopColor="#5446D6"/></linearGradient>
    <linearGradient id="pg-b" gradientUnits="userSpaceOnUse" x1="8" y1="14" x2="56" y2="46"><stop offset="0" stopColor="#3DE4C7"/><stop offset="1" stopColor="#0E9BA9"/></linearGradient>
    </defs>
    <path d="M7 20.2a2 2 0 0 1 1-1.7L19 12v38.5L10 55.7A2 2 0 0 1 7 54Z" fill="url(#pg-l)"/>
    <path d="M19 12l5 2.9v32.7l-5 2.9Z" fill="#1E41B5"/>
    <path d="M57 20.2a2 2 0 0 0-1-1.7L45 12v38.5l9 5.2a2 2 0 0 0 3-1.7Z" fill="url(#pg-r)"/>
    <path d="M45 12l-5 2.9v32.7l5 2.9Z" fill="#3D35A8"/>
    <path d="M30 24h4v12h-4Z" fill="#0C8794"/>
    <path d="M11 35c2.5-13 10-21 21-21s18.5 8 21 21h-7.5C43.5 26 38.5 21.5 32 21.5S20.5 26 18.5 35Z" fill="url(#pg-b)"/>
    <path d="M5 35h54v4.5a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2Z" fill="url(#pg-b)"/>
    <path d="M7 41.5h50l-2.5 3h-45Z" fill="#0B7F8C"/>
    </svg>
  );
}
