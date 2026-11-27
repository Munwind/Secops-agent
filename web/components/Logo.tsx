// Logo Hệ thống đa tác tử SecOps: khiên (an ninh) chứa 3 tác tử nối về một tác tử điều phối ở giữa.
export default function Logo({ size = 34, light = false }: { size?: number; light?: boolean }) {
  const id = light ? "lgL" : "lgD";
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" role="img" aria-label="Logo Hệ thống đa tác tử SecOps">
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="1" y2="1">
          {light ? (<><stop offset="0" stopColor="#ffffff" /><stop offset="1" stopColor="#ffe3f1" /></>)
                 : (<><stop offset="0" stopColor="#ff4fa3" /><stop offset=".55" stopColor="#a50064" /><stop offset="1" stopColor="#6b0042" /></>)}
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="60" height="60" rx="16" fill={`url(#${id})`} />
      <path d="M32 11 L50 18 V31 C50 42.5 42.5 50.5 32 54 C21.5 50.5 14 42.5 14 31 V18 Z" fill="none"
        stroke={light ? "#a50064" : "#fff"} strokeWidth="3.2" strokeLinejoin="round" />
      <g stroke={light ? "#a50064" : "#fff"} strokeWidth="2.4" strokeLinecap="round">
        <line x1="32" y1="33" x2="32" y2="22" />
        <line x1="32" y1="33" x2="23" y2="39" />
        <line x1="32" y1="33" x2="41" y2="39" />
      </g>
      <g fill={light ? "#a50064" : "#fff"}>
        <circle cx="32" cy="22" r="3.6" />
        <circle cx="23" cy="39.5" r="3.6" />
        <circle cx="41" cy="39.5" r="3.6" />
      </g>
      <circle cx="32" cy="33" r="5" fill={light ? "#ff4fa3" : "#ff9ccf"} stroke={light ? "#a50064" : "#fff"} strokeWidth="2.2" />
    </svg>
  );
}
