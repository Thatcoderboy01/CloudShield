import { animate, motion, useMotionValue, useTransform } from "framer-motion";
import { useEffect } from "react";
import { usePreferences } from "../../hooks/Preferences";
import { NA } from "../../lib/format";

/** Tweens between numeric values; renders an em dash when no real value exists. */
export function AnimatedNumber({ value, format, className }: {
  value: number | undefined; format: (value: number) => string; className?: string;
}) {
  const { reducedMotion } = usePreferences();
  const motionValue = useMotionValue(value ?? 0);
  const text = useTransform(motionValue, (latest) => format(latest));

  useEffect(() => {
    if (value === undefined) return;
    if (reducedMotion) {
      motionValue.set(value);
      return;
    }
    const controls = animate(motionValue, value, { duration: 0.75, ease: [0.22, 1, 0.36, 1] });
    return () => controls.stop();
  }, [value, reducedMotion, motionValue]);

  if (value === undefined || !Number.isFinite(value)) return <span className={className}>{NA}</span>;
  return <motion.span className={className}>{text}</motion.span>;
}
