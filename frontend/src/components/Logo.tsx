export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-label="PatchGap">
      <rect x="1" y="1" width="62" height="62" rx="14" fill="#101216" stroke="#2a2f3a" strokeWidth="2" />
      <path d="M28 13 L15 18 V32 C15 41 21 47 28 51 V13 Z" fill="#e5e7eb" />
      <path d="M36 13 L49 18 V32 C49 41 43 47 36 51 V13 Z" fill="#8b92a5" />
      <rect x="22" y="28" width="20" height="7" rx="3.5" fill="#3b82f6" />
    </svg>
  );
}
