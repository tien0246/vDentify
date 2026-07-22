import { theme } from "../theme"
import { ActionButton } from "./action-button"

export interface ConfirmDialogProps {
  visible?: boolean
  focusedAction: "cancel" | "confirm"
  onCancel: () => void
  onConfirm: () => void
}

export function ConfirmDialog(props: ConfirmDialogProps) {
  return (
    <box
      id="confirm-stop-dialog"
      visible={props.visible ?? true}
      position="absolute"
      width="60%"
      height={7}
      left="20%"
      top="50%"
      border
      borderColor={theme.borderFocus}
      backgroundColor={theme.surface}
      flexDirection="column"
      padding={1}
      zIndex={10}
    >
      <text fg={theme.text}>Stop analysis?</text>
      <text fg={theme.textMuted}>The backend will receive a graceful interrupt.</text>
      <box height={1} marginTop={1} flexDirection="row" gap={1}>
        <ActionButton
          label="Keep running"
          focused={props.focusedAction === "cancel"}
          onPress={props.onCancel}
        />
        <ActionButton
          label="Stop"
          variant="danger"
          focused={props.focusedAction === "confirm"}
          onPress={props.onConfirm}
        />
      </box>
    </box>
  )
}
