import { ShieldCheck } from 'lucide-react';

interface BrandMarkProps {
  size?: number;
}

export function BrandMark({ size = 36 }: BrandMarkProps) {
  return (
    <div
      className="brand-mark"
      style={{ width: size, height: size, borderRadius: Math.round(size * 0.25) }}
      aria-hidden="true"
    >
      <ShieldCheck size={Math.round(size * 0.56)} strokeWidth={2.2} />
    </div>
  );
}
