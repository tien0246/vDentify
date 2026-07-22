import { StructuredView } from "./structured-view"

export interface ReportViewProps {
  report: unknown
}

export function ReportView(props: ReportViewProps) {
  return (
    <StructuredView
      id="report-view"
      value={props.report}
      emptyMessage="The final report is not ready."
    />
  )
}
