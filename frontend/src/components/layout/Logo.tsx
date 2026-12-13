export function LogoMark({ size = 30 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden>
      <defs>
        <linearGradient id="cs-logo" x1="4" y1="2" x2="28" y2="30" gradientUnits="userSpaceOnUse">
          <stop stopColor="#38A3FF" />
          <stop offset="1" stopColor="#1677FF" />
        </linearGradient>
      </defs>
      <path d="M16 2.5 4.5 6.8v8.4c0 7.2 4.7 12.2 11.5 14.3 6.8-2.1 11.5-7.1 11.5-14.3V6.8L16 2.5Z" fill="rgba(22,119,255,0.14)" stroke="url(#cs-logo)" strokeWidth="1.6" strokeLinejoin="round" />
      <path d="M10.5 21v-6.2a5.5 5.5 0 0 1 11 0V21" stroke="#31D9F2" strokeWidth="1.8" strokeLinecap="round" />
      <path d="M16 12.2V21" stroke="#E8F0FB" strokeWidth="1.8" strokeLinecap="round" />
    </svg>
  );
}
