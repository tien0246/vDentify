# Thiết kế lại giao diện OpenTUI theo hướng opencode, tối ưu cho multi-agent

Ngày: 2026-07-22
Phạm vi: `tui/src/**` (frontend Solid + `@opentui`), không đổi `src/patchpoc/runtime/**` (event protocol Python giữ nguyên).

## 1. Vấn đề

Ảnh chụp hiện tại (`docs/screenshots/patchpoc-wide.png`, `patchpoc-compact.png`) cho thấy UI phẳng, đơn sắc, không có phân cấp thị giác dù `tui/src/theme.ts` đã định nghĩa một bảng màu Everforest ấm khá đẹp (accent vàng `#e6b85c`, success xanh lá `#83c092`, error đỏ `#e67e80`, info xanh `#a7c080`).

Nguyên nhân gốc, xác nhận bằng code:

- `statusColor()` (`tui/src/theme.ts:21`) được định nghĩa nhưng **không được gọi ở bất kỳ đâu** trong `tui/src/`. Toàn bộ icon trạng thái (`✓ ● × ○`), dòng sidebar, log entry chỉ dùng `theme.text`/`theme.textMuted` cố định.
- Sidebar (`tui/src/components/work-unit-list.tsx`) dùng component `<select>` built-in của `@opentui/core`. Đã xác minh trong `SelectRenderable.refreshFrameBuffer` (bundled `index.node.js`): mỗi dòng được vẽ bằng `frameBuffer.drawText(nameContent, ..., nameColor)` với **một màu duy nhất cho cả dòng**, chọn giữa `selectedTextColor` (dòng đang chọn) và `textColor`/`focusedTextColor` (mọi dòng khác). Không có API nhận `StyledText`/màu theo từng ký tự, không có màu theo từng dòng không được chọn.
  → Đây là giới hạn cấu trúc: **không thể** tô màu theo trạng thái (running=vàng, verified=xanh, failed=đỏ) cho từng dòng trong sidebar nếu tiếp tục dùng `<select>`. Phải thay bằng list tự dựng.
- Layout không phản ánh rằng nhiều candidate/agent chạy song song — người dùng phải chọn từng dòng trong sidebar để biết ai đang chạy, không có cái nhìn tổng quan "đang có N agent chạy cùng lúc, agent nào".

## 2. Mục tiêu / Ngoài phạm vi

Mục tiêu:
- Áp dụng đúng bảng màu theo trạng thái ở mọi nơi hiển thị trạng thái.
- Thêm một dải hiển thị tất cả agent đang chạy song song (ticker), không cần chọn từng dòng mới biết ai đang chạy.
- Giữ mô hình tương tác đã ổn định: chọn 1 candidate → xem chi tiết qua tab Activity/Evidence/Result/Issues, điều hướng Tab/Enter/mũi tên, scroll log, copy text — không đổi hành vi này.
- Test bằng giả định terminal truecolor (iTerm2/kitty/wezterm/Ghostty).

Ngoài phạm vi (không làm trong lần này):
- Không đổi event protocol (`src/patchpoc/runtime/events.py`), không đổi `structured_backend.py`, không đổi `reducer.ts`/`state.ts`/`selectors.ts` core (chỉ thêm selector thuần suy ra từ state có sẵn nếu cần cho ticker).
- Không tối ưu cho terminal không hỗ trợ truecolor (256-color fallback) — đã được xác nhận là giả định truecolor.
- Không đổi `report_formatter.py` (Rich final report) — không liên quan OpenTUI.

## 3. Ngôn ngữ thị giác

- `theme.ts`: giữ palette hiện có, thêm object `spinnerFrames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]` và hook `useSpinnerFrame()` (interval ~80ms, dùng `createSignal` + `setInterval`, dọn dẹp trong `onCleanup`) để mọi nơi cần hiệu ứng "đang chạy" dùng chung, không tự viết interval rải rác.
- Hàm `statusColor()` được export và dùng thống nhất tại: icon trạng thái trong list mới, ticker, `LogView` (theo `kind`: `llm`→accent, `tool`→info, `diagnostic`/error→error hoặc warning theo status), `DetailHeader`.
- Quy ước icon + màu (áp dụng mọi nơi):
  - `running` / `investigating` → spinner braille, màu `theme.accent`
  - `completed` / `verified` / `success` → `✓`, màu `theme.success`
  - `failed` / `agent_error` / `rejected` / `error` → `×`, màu `theme.error`
  - `warning` / `insufficient` → `!`, màu `theme.warning`
  - `pending` / khác → `○`, màu `theme.textMuted`
- Sidebar: mỗi dòng có thanh accent trái 1 ký tự (`▍`) tô theo `statusColor(status)`, tách biệt 3 nhóm bằng label uppercase-muted `SYSTEM` / `CANDIDATES` / `REPORT` (thay vì nối liền các dòng như hiện tại trong `buildWorkflowItems`).

## 4. Thay đổi component

### 4.1 `WorkUnitList` → tự dựng list (bỏ `<select>`)

Lý do bắt buộc: đã chứng minh ở mục 1, `<select>` built-in không hỗ trợ màu theo từng dòng.

Thiết kế thay thế, giữ nguyên props interface hiện có (`items`, `selectedId`, `focused`, `showDescriptions`, `summary`, `onChange`, `onOpen`) để `app.tsx` không cần sửa cách gọi ngoài việc đổi import:

- Render bằng `<box flexDirection="column">` + `<For each={groupedItems()}>`, mỗi item là một `<box flexDirection="row">` gồm: thanh accent trái (`<text fg={statusColor(item.status)}>▍</text>`), icon/spinner, tên, mô tả muted bên dưới (giữ layout 2 dòng như cũ khi `showDescriptions`).
- Quản lý scroll thủ công bằng `<scrollbox>` (đã dùng ở `LogView`, tái dùng pattern tương tự) thay vì scroll nội bộ của `<select>`.
- Quản lý phím mũi tên lên/xuống + Enter bằng `useKeyboard` cục bộ trong component khi `props.focused === true` (giữ đúng semantics `moveUp`/`moveDown`/`selectCurrent` mà `SelectRenderable` từng làm), gọi `onChange`/`onOpen` tương ứng.
- Bắt mouse click theo dòng bằng `onMouseDown` trên từng `<box>` dòng (opentui hỗ trợ sự kiện chuột trên `box`, dùng lại cách `useSelectionHandler` đã dùng cho copy text ở `app.tsx`).
- Chi phí thêm so với ước tính ban đầu: đây là phần việc lớn nhất của thiết kế này (thay thế toàn bộ list thay vì chỉ đổi màu), nhưng là điều kiện bắt buộc để đạt hiệu ứng "wow" thật (mỗi dòng có màu sắc riêng theo trạng thái), không phải chi tiết trang trí có thể bỏ qua.

### 4.2 `AgentTicker` (component mới, `tui/src/components/agent-ticker.tsx`)

- Vị trí: giữa `RunHeader` và khối `sidebar + detail-pane` trong `app.tsx`.
- Hiển thị điều kiện: chỉ render khi `activeCandidateCount() > 1` (đã có sẵn memo này trong `app.tsx:363`). Với 0 hoặc 1 agent chạy, ẩn hoàn toàn (`visible={false}`, height 0) — tránh chiếm chỗ vô ích khi không cần.
- Dữ liệu: suy ra thuần từ state có sẵn, không cần selector/event mới —
  ```
  candidateOrder
    .map(id => ({ candidate: candidates[id], scopes: candidateScopes(state, id) }))
    .filter(({ scopes }) => scopes.some(s => s.status === "running"))
  ```
- Mỗi chip: `<box flexDirection="row" onMouseDown={...}>` chứa spinner màu `theme.accent` + tên candidate rút gọn (`functionName`, cắt bằng `…` nếu quá 16 ký tự) + thời gian chạy (`elapsedSeconds` của scope hiện tại, định dạng như hàm `elapsed()` có sẵn trong `app.tsx:78`). Chip đang được chọn trong sidebar có nền `theme.surfaceRaised`.
- Bấm/Enter trên chip gọi lại đúng hàm `selectScopeId(candidateRowId, false)` đã có trong `app.tsx`, không tạo state selection riêng.
- Responsive: ẩn hẳn ở `mode() === "narrow"` (< 80 cột, theo `layoutMode()` hiện có ở `app.tsx:257`). Ở `compact`/`wide`, nếu tổng bề rộng chip vượt quá màn hình thì cho `<scrollbox scrollX>` cuộn ngang, không wrap xuống dòng (giữ chiều cao cố định 1 dòng).

### 4.3 `RunHeader`

- Dot trạng thái: đổi từ ký tự tĩnh (`● / ✓ / × / ○`) sang dùng chung logic mục 3 — spinner khi `running`, màu theo `statusColor(props.status)`.
- Bố cục lại dòng 1 thành 3 vùng trong cùng `<box flexDirection="row" justifyContent="space-between">`: trái = tên app + dot; phải = không đổi nội dung nhưng tách bằng `·` màu `theme.textMuted` giữa các số liệu (giữ nguyên `runSummary()` hiện có, chỉ đổi màu dấu phân cách).
- Không đổi `compact` behavior (ẩn dòng 2 khi `props.compact`).

### 4.4 `DetailHeader` / `DetailTabs`

- `DetailHeader`: đổi dòng đầu thành dạng breadcrumb `name › stage hiện tại` khi có `workflow`/stage info, dùng `statusColor(item.status)` cho tên thay vì `theme.text` cố định.
- `DetailTabs`: đã xác minh trong `TabSelectRenderable.refreshFrameBuffer` — khi `showUnderline=true` (đã bật sẵn ở `tui/src/components/detail-tabs.tsx:31`), gạch chân được vẽ bằng chính `selectedTextColor` (đã là `theme.accent` sẵn). Component này **đã đúng** theo ngôn ngữ thị giác mới, không cần sửa. Việc còn lại chỉ là xác nhận bằng mắt sau khi build lại (mục 8) rằng nó thực sự hiển thị đúng màu trong terminal thật — vì ảnh chụp hiện có (`docs/screenshots/*.png`) có thể không phản ánh đúng màu thật do cách `capture-screenshots.tsx` xuất ảnh (`captureCharFrame`), nên không thể kết luận chỉ từ ảnh rằng component này đang sai.

### 4.5 `LogView`

- `headline()`/`operationMark()` (`tui/src/components/log-view.tsx:20-30`): tách màu ra khỏi text phẳng — bọc phần icon bằng `<text fg={statusColor(entry.status)}>` riêng, phần còn lại giữ `theme.text`/`theme.textMuted` như hiện tại. Vì `<text>` (không phải `<select>`) hỗ trợ `fg` per-element bình thường, đây là thay đổi rẻ, không có giới hạn kỹ thuật như mục 4.1.
- Thêm màu theo `kind`: `llm` → `theme.accent`, `tool` → `theme.info`, còn lại giữ `theme.textMuted`.

### 4.6 `ActionBar` / `ActionButton`

- Đổi label hiển thị dạng `[Tab] switch` với phần phím trong ngoặc màu `theme.accent`, phần mô tả màu `theme.textMuted` — cần sửa `ActionButton` để nhận 2 phần (`keyHint`, `label`) thay vì 1 chuỗi `label` duy nhất như hiện tại. Đây là thay đổi có kiểm soát, không ảnh hưởng `ActionBarProps`/logic chọn action trong `app.tsx`.

## 5. Luồng dữ liệu

Không thêm event, không đổi `EventEnvelope`, không đổi `reducer.ts`/`state.ts`. `AgentTicker` và mọi màu sắc suy ra thuần từ `FrontendState` đã có, dùng lại các hàm thuần đã tồn tại trong `app.tsx` (`candidateScopes`, `currentCandidateScope`, `elapsed`, `activeCandidateCount`). Rủi ro hồi quy thấp vì không chạm vào `backend.ts`/`protocol.ts`.

## 6. Responsive

| Mode | width | Ticker | Sidebar | Detail |
|---|---|---|---|---|
| wide | ≥120 | hiện, scroll ngang nếu tràn | 44 cols, border | flexGrow 1 |
| compact | 80–119 | hiện, scroll ngang nếu tràn | 34 cols, border | flexGrow 1 |
| narrow | <80 | ẩn hoàn toàn | 100% (màn hình list) hoặc ẩn (màn hình detail) | như hiện tại |

(Bảng dựa trên `layoutMode()` hiện có tại `tui/src/app.tsx:257-261`, không đổi ngưỡng.)

## 7. Edge cases

- 0 candidate đang chạy (mới khởi động / đã xong hết): ticker ẩn, sidebar vẫn hiển thị bình thường.
- Đúng 1 candidate: ticker ẩn (không cần thiết khi không có "song song" để so sánh), toàn bộ thông tin đã có trong sidebar + detail.
- Nhiều hơn số chip vừa màn hình: scroll ngang trong ticker, không wrap — tránh tăng chiều cao gây giật layout khi số agent thay đổi liên tục.
- Terminal không hỗ trợ Unicode braille đầy đủ: ngoài phạm vi (đã chọn giả định terminal hiện đại ở bước hỏi yêu cầu).

## 8. Testing

- Cập nhật `tui/test/layout.test.tsx`: thêm case kiểm tra `AgentTicker` ẩn khi `activeCandidateCount <= 1`, hiện khi `> 1`, và ẩn ở `narrow` mode bất kể số candidate.
- Cập nhật `tui/test/interactions.test.tsx`: thêm case điều hướng bằng bàn phím trong `WorkUnitList` mới (thay `<select>`) để đảm bảo `moveUp`/`moveDown`/`Enter` hoạt động giống hệt hành vi cũ — đây là test quan trọng nhất vì rủi ro cao nhất của thiết kế là ở việc tự dựng lại list.
- Cập nhật `tui/scripts/capture-screenshots.tsx`: thêm 1 kịch bản mới `multi-agent` với 5-6 candidate đang `running` đồng thời để chứng minh ticker + màu sắc theo trạng thái hoạt động đúng, bên cạnh 3 kịch bản `wide/compact/narrow` đã có. Chạy lại toàn bộ 4 screenshot, so sánh trước/sau bằng mắt trước khi coi là xong.
- `tui/test/reducer.test.ts`, `tui/test/backend.test.ts`, `tui/test/clipboard.test.ts`: không cần đổi vì không chạm `reducer.ts`/`backend.ts`/`services/clipboard.ts`.

## 9. Danh sách file bị ảnh hưởng

Sửa:
- `tui/src/theme.ts` (thêm spinner frames + hook)
- `tui/src/app.tsx` (chèn `AgentTicker`, đổi import `WorkUnitList`)
- `tui/src/components/work-unit-list.tsx` (viết lại, bỏ `<select>`)
- `tui/src/components/run-header.tsx`
- `tui/src/components/detail-header.tsx`
- `tui/src/components/log-view.tsx`
- `tui/src/components/action-bar.tsx`
- `tui/src/components/action-button.tsx`
- `tui/scripts/capture-screenshots.tsx`
- `tui/test/layout.test.tsx`, `tui/test/interactions.test.tsx`

Thêm mới:
- `tui/src/components/agent-ticker.tsx`

Không đổi:
- `tui/src/components/detail-tabs.tsx` (đã đúng theo ngôn ngữ thị giác mới, xem mục 4.4).
- Mọi thứ trong `src/patchpoc/runtime/**`, `src/patchpoc/tui_launcher.py`, `tui/src/backend.ts`, `tui/src/protocol.ts`, `tui/src/reducer.ts`, `tui/src/state.ts`, `tui/src/selectors.ts`, `tui/src/services/clipboard.ts`.
