# Form Extraction Schema (`website_intelligence/models.py`)

## `ExtractedForm`
| Field | Type | Description |
|---|---|---|
| `form_identifier` | `str` | `id`, `name`, or `form_<index>` |
| `form_index` | `int` | 0-based index in document |
| `form_name` / `form_id` | `Optional[str]` | HTML `name` / `id` attributes |
| `raw_action` | `Optional[str]` | Raw `action` attribute |
| `action_url` | `Optional[str]` | Resolved absolute HTTP/HTTPS URL (or `null` if invalid) |
| `normalized_action_hostname` | `Optional[str]` | Lowercase destination hostname |
| `http_method` | `str` | Uppercase HTTP method (default `GET`) |
| `enctype` | `str` | Form encoding type |
| `target` / `autocomplete` | `Optional[str]` | Form `target` / `autocomplete` attributes |
| `is_relative_action` | `bool` | Whether `action` was relative |
| `origin_relationship` | `Literal["same_origin", "cross_origin", "invalid", "not_observable"]` | Origin comparison against `page_url` |
| `fieldsets` | `List[FormFieldsetInfo]` | Extracted `<fieldset>` legends & disabled state |
| `inputs` | `List[FormInputMetadata]` | All extracted form controls |
| `buttons` | `List[FormButtonMetadata]` | Submit/reset/button controls & `formaction` |
| `hidden_field_count` / `visible_input_count` | `int` | Counts (hidden fields are not flagged malicious by default) |

## `FormInputMetadata`
Includes `field_index`, `tag_name` (`input` | `select` | `textarea` | `button`), `input_type`, `name`, `input_id`, `placeholder`, `associated_label` (`<label for>`, wrapping `<label>`, or `aria-labelledby`), `aria_label`, `aria_description` (`aria-describedby`), `fieldset_legend`, `required`, `disabled`, `readonly`, `autocomplete`, `max_length`, `min_length`, `pattern`, `options` (`FormSelectOption[]`), and `value_present` (`bool` only — **actual values are never extracted or stored**).
