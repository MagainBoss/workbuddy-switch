import { cn } from "@/lib/utils";
import workbuddyIcon from "@/assets/workbuddy-official-icon.png";

const appIconUrl = `${import.meta.env.BASE_URL}icon-transparent.png`;

interface MarkProps {
  size?: number;
  className?: string;
}

/**
 * WorkBuddy 官方应用图标。
 */
export function WorkBuddyMark({ size = 32, className }: MarkProps) {
  return (
    <span
      aria-hidden
      className={cn("relative inline-flex shrink-0 overflow-hidden rounded-[22%]", className)}
      style={{ width: size, height: size }}
    >
      <img
        src={workbuddyIcon}
        alt=""
        className="absolute left-1/2 top-1/2 size-[118%] max-w-none -translate-x-1/2 -translate-y-1/2 object-cover"
      />
    </span>
  );
}

/**
 * 档位角标：复用官方图标 + 角标区分档位，不新画图形。
 * 角标文案为 `INTL`（4 字符，比圆形 badge 宽），故按内容撑成胶囊并收紧字号。
 */
function IntlBadge({ size }: { size: number }) {
  const badge = Math.max(11, Math.round(size * 0.46));
  return (
    <span
      className="absolute -bottom-0.5 -right-0.5 inline-flex items-center justify-center rounded-full border border-card bg-foreground px-[3px] font-semibold leading-none text-background"
      style={{ minWidth: badge, height: badge, fontSize: Math.max(6, Math.round(badge * 0.5)) }}
    >
      INTL
    </span>
  );
}

/** WorkBuddy 国际版标记。 */
export function WorkBuddyAiMark({ size = 32, className }: MarkProps) {
  return (
    <span
      aria-hidden
      className={cn("relative inline-flex shrink-0", className)}
      style={{ width: size, height: size }}
    >
      <WorkBuddyMark size={size} />
      <IntlBadge size={size} />
    </span>
  );
}

/** 应用自身的透明角色图标；桌面安装图标仍使用 public/icon.png。 */
export function AppIconMark({ size = 32, className }: MarkProps) {
  return (
    <span
      aria-hidden
      className={cn("inline-flex shrink-0", className)}
      style={{ width: size, height: size }}
    >
      <img src={appIconUrl} alt="" className="size-full object-contain" />
    </span>
  );
}

/**
 * VS Code 内 WorkBuddy Code 扩展标记：**无底块，直接画扩展官方字形**。
 *
 * - 字形取自扩展自带的 `resources/copilot.svg`（24×24 六边形 + S 形镂空，`fill-rule: evenodd`）；
 * - viewBox 裁到字形包围盒 `2.1 0.63 19.8 22.74`（去掉原图四周约 8% 空白）后 `size-full` 铺满；
 * - `currentColor` 着色：颜色随所在按钮 / 文字。
 */
export function VscodeExtMark({ size = 32, className }: MarkProps) {
  return (
    <span
      aria-hidden
      className={cn("inline-flex shrink-0 items-center justify-center", className)}
      style={{ width: size, height: size }}
    >
      <svg viewBox="2.1 0.63 19.8 22.74" fill="none" className="size-full">
        <path
          fillRule="evenodd"
          clipRule="evenodd"
          fill="currentColor"
          d="M12.8186 0.927341C12.3127 0.632261 11.6872 0.632262 11.1814 0.927343L2.90588 5.75472C2.40677 6.04588 2.09985 6.58022 2.09985 7.15805V16.8419C2.09985 17.4198 2.40677 17.9541 2.90588 18.2453L11.1814 23.0727C11.6872 23.3677 12.3127 23.3677 12.8186 23.0727L21.0941 18.2453C21.5932 17.9541 21.9002 17.4198 21.9002 16.8419V7.15806C21.9002 6.58022 21.5932 6.04588 21.0941 5.75473L12.8186 0.927341ZM13.7284 15.7031C13.1528 14.8905 13.4369 13.7562 14.3275 13.3109L16.0465 12.4514C17.173 11.8881 17.2579 10.3127 16.1985 9.63167L8.81052 4.88228C8.43485 4.64078 8.00131 5.09426 8.25945 5.4587L10.2699 8.29701C10.8455 9.10954 10.5613 10.2439 9.67074 10.6892L7.95179 11.5487C6.82527 12.1119 6.74036 13.6873 7.79981 14.3684L15.1877 19.1178C15.5634 19.3593 15.997 18.9058 15.7388 18.5414L13.7284 15.7031Z"
        />
      </svg>
    </span>
  );
}

/** VS Code 内 WorkBuddy Code 扩展的国际版标记：同一字形 + INTL 角标（插件账号分国内 / 国际区）。 */
export function VscodeExtAiMark({ size = 32, className }: MarkProps) {
  return (
    <span
      aria-hidden
      className={cn("relative inline-flex shrink-0", className)}
      style={{ width: size, height: size }}
    >
      <VscodeExtMark size={size} />
      <IntlBadge size={size} />
    </span>
  );
}

export function StatusDot({ on, className }: { on: boolean; className?: string }) {
  return (
    <span
      aria-hidden
      className={cn("size-1.5 shrink-0 rounded-full", on ? "bg-primary" : "bg-muted-foreground/35", className)}
    />
  );
}
