import { theme } from "../theme"

export interface ActionButtonProps {
  label: string
  disabled?: boolean
  focused?: boolean
  variant?: "default" | "danger"
  onPress: () => void
}

export function ActionButton(props: ActionButtonProps) {
  const foreground = () => {
    if (props.disabled) return theme.disabled
    if (props.variant === "danger") return theme.error
    if (props.focused) return theme.accentText
    return theme.text
  }

  return (
    <box
      height={1}
      paddingLeft={1}
      paddingRight={1}
      backgroundColor={props.focused && !props.disabled ? theme.accent : theme.surfaceRaised}
      onMouseDown={() => {
        if (!props.disabled) props.onPress()
      }}
    >
      <text fg={foreground()}>{props.label}</text>
    </box>
  )
}
