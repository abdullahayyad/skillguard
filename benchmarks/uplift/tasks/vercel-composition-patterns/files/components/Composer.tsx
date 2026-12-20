import { forwardRef, useState } from "react";

type Props = {
  channelId: string;
  isThread?: boolean;
  isEditing?: boolean;
  isDMThread?: boolean;
  showAttachments?: boolean;
  showEmojiPicker?: boolean;
  initialText?: string;
  onSubmit: (text: string) => void;
  onCancel?: () => void;
};

export const Composer = forwardRef<HTMLTextAreaElement, Props>(function Composer(
  { channelId, isThread, isEditing, isDMThread, showAttachments, showEmojiPicker, initialText = "", onSubmit, onCancel },
  ref,
) {
  const [text, setText] = useState(initialText);
  const placeholder = isEditing
    ? "Edit message"
    : isThread
      ? isDMThread
        ? "Reply in this DM thread"
        : "Reply in thread"
      : `Message #${channelId}`;

  return (
    <form
      className="composer"
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit(text);
        if (!isEditing) setText("");
      }}
    >
      <textarea ref={ref} value={text} placeholder={placeholder} onChange={(e) => setText(e.target.value)} />
      <div className="composer-footer">
        {showAttachments && !isEditing && <button type="button">Attach</button>}
        {showEmojiPicker && <button type="button">Emoji</button>}
        {isThread && !isEditing && (
          <label>
            <input type="checkbox" /> Also send to channel
          </label>
        )}
        {isEditing && (
          <button type="button" onClick={onCancel}>
            Cancel
          </button>
        )}
        <button type="submit">{isEditing ? "Save" : "Send"}</button>
      </div>
    </form>
  );
});
