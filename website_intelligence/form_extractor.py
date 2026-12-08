"""
Comprehensive HTML Form Extractor (Phase 2).
Uses BeautifulSoup4 (with lxml when available, falling back to html.parser)
to extract every observable HTML form, input, select, textarea, button,
fieldset/legend, label, ARIA description, and validation attribute.

Privacy invariant: NEVER collects or stores actual input values.
"""

from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup, Tag

from .models import (
    ExtractedForm,
    FormButtonMetadata,
    FormExtractionResult,
    FormFieldsetInfo,
    FormInputMetadata,
    FormSelectOption,
)


def _select_parser() -> str:
    try:
        import lxml  # noqa: F401
        return "lxml"
    except ImportError:
        return "html.parser"


def _clean_text(raw: Optional[str], max_len: int = 200) -> Optional[str]:
    if not raw:
        return None
    cleaned = " ".join(str(raw).split()).strip()
    return cleaned[:max_len] if cleaned else None


def _parse_int_attr(tag: Tag, attr: str) -> Optional[int]:
    val = tag.get(attr)
    if val is None:
        return None
    try:
        parsed = int(str(val).strip())
        return parsed if parsed >= 0 else None
    except (ValueError, TypeError):
        return None


def _build_id_text_map(soup: BeautifulSoup) -> Dict[str, str]:
    """Map element id -> normalized text for aria-labelledby / aria-describedby lookup."""
    id_map: Dict[str, str] = {}
    for el in soup.find_all(attrs={"id": True}):
        el_id = str(el.get("id") or "").strip()
        if el_id:
            txt = _clean_text(el.get_text(" ", strip=True), max_len=240)
            if txt:
                id_map[el_id] = txt
    return id_map


def _build_label_for_map(soup: BeautifulSoup) -> Dict[str, str]:
    """Map input id -> <label for='...'> text."""
    labels: Dict[str, str] = {}
    for lbl in soup.find_all("label"):
        for_id = str(lbl.get("for") or "").strip()
        if for_id:
            txt = _clean_text(lbl.get_text(" ", strip=True), max_len=200)
            if txt:
                labels[for_id] = txt
    return labels


def _resolve_associated_label(
    el: Tag,
    label_for_map: Dict[str, str],
    id_text_map: Dict[str, str],
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Return (associated_label, aria_label, aria_description) for a form control."""
    aria_label = _clean_text(el.get("aria-label"), max_len=200)

    aria_labelledby = str(el.get("aria-labelledby") or "").strip()
    labelledby_text = None
    if aria_labelledby:
        parts = [id_text_map[ref] for ref in aria_labelledby.split() if ref in id_text_map]
        if parts:
            labelledby_text = _clean_text(" ".join(parts), max_len=240)

    aria_describedby = str(el.get("aria-describedby") or "").strip()
    aria_desc = None
    if aria_describedby:
        parts = [id_text_map[ref] for ref in aria_describedby.split() if ref in id_text_map]
        if parts:
            aria_desc = _clean_text(" ".join(parts), max_len=240)

    el_id = str(el.get("id") or "").strip()
    assoc_label = label_for_map.get(el_id) if el_id else None

    if not assoc_label:
        parent_label = el.find_parent("label")
        if parent_label is not None:
            assoc_label = _clean_text(parent_label.get_text(" ", strip=True), max_len=200)

    if not assoc_label:
        assoc_label = labelledby_text

    return assoc_label, aria_label, aria_desc


def _resolve_fieldset_legend(el: Tag) -> Optional[str]:
    fs = el.find_parent("fieldset")
    if fs is None:
        return None
    legend = fs.find("legend")
    if legend is None:
        return None
    return _clean_text(legend.get_text(" ", strip=True), max_len=160)


def _normalize_form_action(
    raw_action: Optional[str],
    page_url: str,
    page_hostname: str,
) -> Tuple[Optional[str], Optional[str], bool, str]:
    """
    Resolve form action against page_url and determine origin relationship.
    Returns (action_url, normalized_action_hostname, is_relative, origin_relationship).
    """
    if raw_action is None or str(raw_action).strip() == "":
        # Empty/missing action submits to current page URL (same_origin)
        return page_url, page_hostname or None, True, "same_origin"

    cleaned = str(raw_action).strip()
    lower = cleaned.lower()
    if lower.startswith(("javascript:", "data:", "vbscript:")):
        return None, None, False, "invalid"
    if cleaned.startswith("#"):
        return page_url, page_hostname or None, True, "same_origin"

    is_relative = not (lower.startswith("http://") or lower.startswith("https://") or lower.startswith("//"))
    try:
        resolved = urljoin(page_url, cleaned)
        parsed_page = urlparse(page_url)
        parsed_action = urlparse(resolved)
        if parsed_action.scheme.lower() not in ("http", "https") or not parsed_action.hostname:
            return None, None, is_relative, "invalid"

        action_host = parsed_action.hostname.lower()
        page_port = parsed_page.port or (443 if parsed_page.scheme.lower() == "https" else 80)
        action_port = parsed_action.port or (443 if parsed_action.scheme.lower() == "https" else 80)

        same_origin = (
            parsed_action.scheme.lower() == parsed_page.scheme.lower()
            and action_host == page_hostname.lower()
            and action_port == page_port
        )
        return resolved, action_host, is_relative, ("same_origin" if same_origin else "cross_origin")
    except Exception:
        return None, None, is_relative, "invalid"


def _extract_control(
    el: Tag,
    field_index: int,
    label_for_map: Dict[str, str],
    id_text_map: Dict[str, str],
) -> FormInputMetadata:
    tag_name = el.name.lower()
    if tag_name == "select":
        input_type = "select"
    elif tag_name == "textarea":
        input_type = "textarea"
    elif tag_name == "button":
        input_type = str(el.get("type") or "submit").strip().lower() or "submit"
    else:
        input_type = str(el.get("type") or "text").strip().lower() or "text"

    assoc_label, aria_label, aria_desc = _resolve_associated_label(el, label_for_map, id_text_map)
    legend = _resolve_fieldset_legend(el)

    options: List[FormSelectOption] = []
    if tag_name == "select":
        for opt in el.find_all("option")[:100]:
            opt_val = opt.get("value")
            options.append(
                FormSelectOption(
                    label=_clean_text(opt.get_text(" ", strip=True), max_len=120) or "",
                    value_present=opt_val is not None and str(opt_val) != "",
                    selected=opt.has_attr("selected"),
                    disabled=opt.has_attr("disabled"),
                )
            )

    if tag_name == "textarea":
        value_present = bool((el.get_text() or "").strip())
    elif tag_name == "select":
        value_present = any(o.selected and o.value_present for o in options)
    else:
        raw_val = el.get("value")
        value_present = raw_val is not None and str(raw_val) != ""

    return FormInputMetadata(
        field_index=field_index,
        tag_name=tag_name if tag_name in ("input", "select", "textarea", "button") else "input",
        input_type=input_type,
        name=_clean_text(el.get("name"), max_len=120),
        input_id=_clean_text(el.get("id"), max_len=120),
        placeholder=_clean_text(el.get("placeholder"), max_len=160),
        associated_label=assoc_label,
        aria_label=aria_label,
        aria_description=aria_desc,
        fieldset_legend=legend,
        required=el.has_attr("required") or str(el.get("aria-required") or "").lower() == "true",
        disabled=el.has_attr("disabled"),
        readonly=el.has_attr("readonly"),
        autocomplete=_clean_text(el.get("autocomplete"), max_len=64),
        max_length=_parse_int_attr(el, "maxlength"),
        min_length=_parse_int_attr(el, "minlength"),
        pattern=_clean_text(el.get("pattern"), max_len=200),
        value_present=value_present,
        options=options,
    )


def _extract_button(el: Tag) -> FormButtonMetadata:
    tag_name = el.name.lower()
    if tag_name == "input":
        btype = str(el.get("type") or "submit").strip().lower()
        text = _clean_text(el.get("value"), max_len=120) or ""
    else:
        btype = str(el.get("type") or "submit").strip().lower()
        text = _clean_text(el.get_text(" ", strip=True), max_len=120) or ""

    return FormButtonMetadata(
        button_type=btype or "submit",
        text=text,
        name=_clean_text(el.get("name"), max_len=120),
        button_id=_clean_text(el.get("id"), max_len=120),
        aria_label=_clean_text(el.get("aria-label"), max_len=160),
        disabled=el.has_attr("disabled"),
        formaction=_clean_text(el.get("formaction"), max_len=500),
    )


def extract_forms_from_html(html: str, page_url: str) -> FormExtractionResult:
    """Parse HTML safely and extract all observable forms, controls, buttons, and fieldsets."""
    parsed_page = urlparse(page_url or "")
    page_hostname = (parsed_page.hostname or "").lower()
    parser_backend = _select_parser()
    warnings: List[str] = []

    if not html or not html.strip():
        return FormExtractionResult(
            page_url=page_url,
            page_hostname=page_hostname,
            parser_backend=parser_backend,
            total_forms=0,
            forms=[],
            orphan_inputs=[],
            parse_warnings=["Empty HTML document provided."],
        )

    try:
        soup = BeautifulSoup(html, parser_backend)
    except Exception as exc:
        warnings.append(f"Primary parser '{parser_backend}' failed ({type(exc).__name__}); fell back to html.parser.")
        parser_backend = "html.parser"
        soup = BeautifulSoup(html, "html.parser")

    label_for_map = _build_label_for_map(soup)
    id_text_map = _build_id_text_map(soup)

    extracted_forms: List[ExtractedForm] = []
    seen_control_ids: set[int] = set()

    for idx, form_tag in enumerate(soup.find_all("form")):
        form_id = _clean_text(form_tag.get("id"), max_len=120)
        form_name = _clean_text(form_tag.get("name"), max_len=120)
        form_identifier = form_id or form_name or f"form_{idx}"

        raw_action = form_tag.get("action")
        raw_action_str = str(raw_action).strip() if raw_action is not None else None
        action_url, action_host, is_relative, origin_rel = _normalize_form_action(
            raw_action_str, page_url, page_hostname
        )

        method = str(form_tag.get("method") or "GET").strip().upper() or "GET"
        enctype = (
            str(form_tag.get("enctype") or "application/x-www-form-urlencoded").strip().lower()
            or "application/x-www-form-urlencoded"
        )
        target = _clean_text(form_tag.get("target"), max_len=64)
        autocomplete = _clean_text(form_tag.get("autocomplete"), max_len=32)

        fieldsets: List[FormFieldsetInfo] = []
        for fs in form_tag.find_all("fieldset"):
            legend_tag = fs.find("legend")
            legend_text = _clean_text(legend_tag.get_text(" ", strip=True), max_len=160) if legend_tag else ""
            fieldsets.append(FormFieldsetInfo(legend=legend_text or "", disabled=fs.has_attr("disabled")))

        inputs: List[FormInputMetadata] = []
        buttons: List[FormButtonMetadata] = []
        hidden_count = 0
        visible_count = 0

        controls = form_tag.find_all(["input", "select", "textarea", "button"])
        for c_idx, ctrl in enumerate(controls):
            seen_control_ids.add(id(ctrl))
            cname = ctrl.name.lower()
            ctype = str(ctrl.get("type") or "").strip().lower()

            if cname == "button" or (cname == "input" and ctype in ("submit", "button", "reset", "image")):
                buttons.append(_extract_button(ctrl))
                if cname == "input" and ctype in ("submit", "button"):
                    inputs.append(_extract_control(ctrl, c_idx, label_for_map, id_text_map))
                continue

            meta = _extract_control(ctrl, c_idx, label_for_map, id_text_map)
            inputs.append(meta)
            if meta.input_type == "hidden":
                hidden_count += 1
            else:
                visible_count += 1

        extracted_forms.append(
            ExtractedForm(
                form_identifier=form_identifier,
                form_index=idx,
                form_name=form_name,
                form_id=form_id,
                raw_action=raw_action_str,
                action_url=action_url,
                normalized_action_hostname=action_host,
                http_method=method,
                enctype=enctype,
                target=target,
                autocomplete=autocomplete,
                is_relative_action=is_relative,
                origin_relationship=origin_rel,  # type: ignore[arg-type]
                fieldsets=fieldsets,
                inputs=inputs,
                buttons=buttons,
                hidden_field_count=hidden_count,
                visible_input_count=visible_count,
                is_orphan_group=False,
            )
        )

    # Also capture inputs/selects/textareas outside <form> tags (common in JS/SPA pages)
    orphan_inputs: List[FormInputMetadata] = []
    for o_idx, ctrl in enumerate(soup.find_all(["input", "select", "textarea"])):
        if id(ctrl) in seen_control_ids:
            continue
        orphan_inputs.append(_extract_control(ctrl, o_idx, label_for_map, id_text_map))

    return FormExtractionResult(
        page_url=page_url,
        page_hostname=page_hostname,
        parser_backend=parser_backend,
        total_forms=len(extracted_forms),
        forms=extracted_forms,
        orphan_inputs=orphan_inputs,
        parse_warnings=warnings,
    )
