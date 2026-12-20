import { createContext, forwardRef, useContext, useId } from "react";

type FieldContextValue = { id: string; invalid: boolean };
const FieldContext = createContext<FieldContextValue | null>(null);

type Props = {
  label: string;
  hint?: string;
  error?: string;
  showLabel?: boolean;
  showHint?: boolean;
  value: string;
  onChange: (value: string) => void;
};

export const TextField = forwardRef<HTMLInputElement, Props>(function TextField(
  { label, hint, error, showLabel = true, showHint = true, value, onChange },
  ref,
) {
  const id = useId();
  return (
    <FieldContext.Provider value={{ id, invalid: Boolean(error) }}>
      <div className="field">
        {showLabel && <label htmlFor={id}>{label}</label>}
        <FieldInput ref={ref} value={value} onChange={onChange} />
        {showHint && hint && <p className="hint">{hint}</p>}
        {error && <p className="error">{error}</p>}
      </div>
    </FieldContext.Provider>
  );
});

const FieldInput = forwardRef<HTMLInputElement, { value: string; onChange: (value: string) => void }>(
  function FieldInput({ value, onChange }, ref) {
    const ctx = useContext(FieldContext)!;
    return <input id={ctx.id} ref={ref} aria-invalid={ctx.invalid} value={value} onChange={(e) => onChange(e.target.value)} />;
  },
);
