import type { RefObject } from "react";

type FieldProps = {
  id: string;
  name: string;
  label: string;
  value: string;
  placeholder: string;
  autoFocus?: boolean;
  error: string | null;
  inputRef: RefObject<HTMLInputElement | null>;
  onChange: (value: string) => void;
  onValidate?: (value: string) => void;
  suggestions?: { label: string; values: string[] };
};

export function NodeEditField({
  id, name, label, value, placeholder, error, inputRef, onChange, onValidate, suggestions, autoFocus,
}: FieldProps) {
  const errorId = `${id}-error`;
  return (
    <div>
      <label htmlFor={id} style={{ display: "block", marginBottom: "var(--sp-1)" }}>{label}</label>
      <div style={{ display: "flex", alignItems: "center", gap: "var(--sp-2)" }}>
        <input id={id} autoFocus={autoFocus} ref={inputRef} name={name} className="field-input" value={value}
          style={{ minWidth: 0 }} placeholder={placeholder} spellCheck={false} autoComplete="off"
          aria-invalid={error !== null} aria-describedby={error === null ? undefined : errorId}
          onChange={(event) => { onChange(event.target.value); if (error) onValidate?.(event.target.value); }} onBlur={() => onValidate?.(value)} />
        {suggestions !== undefined && suggestions.values.length > 0 ? (
          <select className="field-select" aria-label={suggestions.label}
            value={suggestions.values.includes(value) ? value : ""}
            onChange={(event) => {
              const selected = event.target.value;
              onChange(selected);
              onValidate?.(selected);
            }}>
            <option value="" disabled>{suggestions.label}</option>
            {[...new Set(suggestions.values)].map((option) => <option key={option} value={option}>{option}</option>)}
          </select>
        ) : null}
      </div>
      {error === null ? null : <p id={errorId} className="field-error">{error}</p>}
    </div>
  );
}
