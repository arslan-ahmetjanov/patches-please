"""Сборка ВКР из markdown в .docx по требованиям кафедры.

Запуск: uv run --with python-docx python thesis/build/build_docx.py

Скрипт читает разделы из ``thesis/src`` в фиксированном порядке, собирает
документ в ``thesis/out/ВКР_Ахметжанов_БИЦз-22-01.docx`` и проверяет
результат: поля, шрифт, интервал, стили заголовков, число таблиц и рисунков,
отсутствие остатков markdown. Если установлен Word и pywin32, дополнительно
обновляется поле содержания, собирается PDF и считается число страниц.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

try:
    from docx import Document
    from docx.enum.section import WD_SECTION
    from docx.enum.style import WD_STYLE_TYPE
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import (
        WD_ALIGN_PARAGRAPH,
        WD_TAB_ALIGNMENT,
        WD_TAB_LEADER,
    )
    from docx.image.image import Image as DocxImage
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Emu, Pt, RGBColor
except ImportError:  # pragma: no cover - сообщение вместо трейсбека
    sys.exit(
        "python-docx не установлен. Запуск:\n"
        "  uv run --with python-docx python thesis/build/build_docx.py"
    )

HERE = Path(__file__).resolve()
THESIS_DIR = HERE.parents[1]
SRC_DIR = THESIS_DIR / "src"
OUT_DIR = THESIS_DIR / "out"
OUTPUT_NAME = "ВКР_Ахметжанов_БИЦз-22-01.docx"

BODY_FONT = "Times New Roman"
BODY_SIZE = Pt(14)
ZERO = Pt(0)
TABLE_SIZE = Pt(12)
CODE_SIZE = Pt(12)
LINE_SPACING = 1.5
FIRST_LINE = Cm(1.25)
PAGE_WIDTH = Cm(21.0)
PAGE_HEIGHT = Cm(29.7)
MARGIN_LEFT = Cm(3.0)
MARGIN_RIGHT = Cm(1.5)
MARGIN_TOP = Cm(2.0)
MARGIN_BOTTOM = Cm(2.0)
CONTENT_WIDTH = Cm(16.5)
MAX_FIGURE_WIDTH = Cm(15.0)
MAX_FIGURE_HEIGHT = Cm(18.0)
# Оценка ширины символа Times New Roman 12 пт и полей ячейки: по ним
# считается минимальная ширина колонки таблицы.
CHAR_WIDTH_CM = 0.22
BOLD_CHAR_WIDTH_CM = 0.24
CELL_PADDING_CM = 0.2

# Порядок разделов. 00-outline.md в документ не входит: это план.
SECTIONS: tuple[tuple[str, str], ...] = (
    ("01-introduction.md", "раздел"),
    ("02-chapter-1.md", "раздел"),
    ("03-chapter-2.md", "раздел"),
    ("04-chapter-3.md", "раздел"),
    ("05-conclusion.md", "раздел"),
    ("sources.md", "источники"),
)

SOURCES_HEADING = "СПИСОК ИСПОЛЬЗОВАННЫХ ИСТОЧНИКОВ"
SOURCES_STOP_MARKER = "что добавить"
STRUCTURAL_STYLE = "Structural Heading"
CHAPTER_STYLE = "Chapter Heading"
CONTENTS_TITLE = "СОДЕРЖАНИЕ"

# Русские аббревиатуры, которые в заголовке главы нельзя переводить в строчные.
ABBREVIATIONS = frozenset(
    ("ГОСТ", "СУБД", "ИИ", "ОС", "БД", "АРМ", "АСУ", "ЭВМ", "ТЗ", "ФОТ", "ВКР", "НИР", "САПР")
)

IMAGE_RE = re.compile(r"^!\[(?P<alt>[^\]]*)\]\((?P<path>[^)]+)\)$")
TABLE_CAPTION_RE = re.compile(r"^Таблица\s+\d+\.\d+\s*[–—-]\s*.+$")
FIGURE_CAPTION_RE = re.compile(r"^Рисунок\s+\d+\.\d+\s*[–—-]\s*.+$")
INLINE_RE = re.compile(r"\*\*(?P<bold>[^*]+)\*\*|`(?P<code>[^`]+)`")
NUMBERED_RE = re.compile(r"^\d+\.\s+")
BULLET_RE = re.compile(r"^[-*+]\s+")
TABLE_ALIGN_RE = re.compile(r"^:?-{3,}:?$")
TOC_STYLE_RE = re.compile(r"(оглавление|toc)\s*[12]$", re.IGNORECASE)
CHAPTER_RE = re.compile(r"^(\d+(?:\.\d+)*)\s+(\S.*)$")

# Что считается началом нового блока при склейке переносов строк.
BLOCK_STARTS = ("#", "|", "```", "![")


@dataclass
class Block:
    """Один блок markdown: заголовок, абзац, таблица, рисунок, список, код."""

    kind: str
    text: str = ""
    level: int = 0
    lines: list[str] = field(default_factory=list)
    cells: list[list[str]] = field(default_factory=list)
    aligns: list[str] = field(default_factory=list)
    image_path: str = ""
    image_alt: str = ""


@dataclass
class Stats:
    """Что попало в документ."""

    headings: int = 0
    paragraphs: int = 0
    tables: int = 0
    figures: int = 0
    sources: int = 0
    skipped_files: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------
# Разбор markdown
# --------------------------------------------------------------------------


def starts_block(line: str) -> bool:
    stripped = line.strip()
    if stripped.startswith(BLOCK_STARTS):
        return True
    return bool(NUMBERED_RE.match(stripped) or BULLET_RE.match(stripped))


def split_row(row: str) -> list[str]:
    return [cell.strip() for cell in row.strip().strip("|").split("|")]


def table_block(rows: list[str]) -> Block:
    cells: list[list[str]] = []
    aligns: list[str] = []
    for index, row in enumerate(rows):
        parsed = split_row(row)
        if index == 1 and parsed and all(TABLE_ALIGN_RE.match(cell) for cell in parsed):
            aligns = [
                "center"
                if cell.startswith(":") and cell.endswith(":")
                else "right"
                if cell.endswith(":")
                else "left"
                for cell in parsed
            ]
            continue
        cells.append(parsed)
    return Block("table", cells=cells, aligns=aligns)


def join_lines(lines: list[str]) -> str:
    return " ".join(line.strip() for line in lines if line.strip())


def parse_markdown(text: str) -> list[Block]:
    lines = text.splitlines()
    blocks: list[Block] = []
    index = 0
    total = len(lines)
    while index < total:
        raw = lines[index]
        stripped = raw.strip()
        if not stripped:
            index += 1
            continue
        if stripped.startswith("```"):
            index += 1
            code: list[str] = []
            while index < total and not lines[index].strip().startswith("```"):
                code.append(lines[index].rstrip())
                index += 1
            index += 1
            blocks.append(Block("code", lines=code))
        elif stripped.startswith("#"):
            level = len(stripped) - len(stripped.lstrip("#"))
            blocks.append(Block("heading", text=stripped[level:].strip(), level=level))
            index += 1
        elif (match := IMAGE_RE.match(stripped)) is not None:
            blocks.append(
                Block(
                    "figure",
                    image_path=match["path"],
                    image_alt=match["alt"],
                )
            )
            index += 1
        elif stripped.startswith("|"):
            rows: list[str] = []
            while index < total and lines[index].strip().startswith("|"):
                rows.append(lines[index])
                index += 1
            blocks.append(table_block(rows))
        elif NUMBERED_RE.match(stripped) or BULLET_RE.match(stripped):
            kind = "item" if NUMBERED_RE.match(stripped) else "bullet"
            collected = [stripped]
            index += 1
            while index < total and lines[index].strip() and not starts_block(lines[index]):
                collected.append(lines[index].strip())
                index += 1
            blocks.append(Block(kind, text=join_lines(collected)))
        else:
            collected = [stripped]
            index += 1
            while index < total and lines[index].strip() and not starts_block(lines[index]):
                collected.append(lines[index].strip())
                index += 1
            blocks.append(Block("para", text=join_lines(collected)))
    return blocks


def split_inline(text: str) -> list[tuple[str, bool]]:
    """Разбивает строку на куски: (текст, полужирный).

    Обратные кавычки убираются, код печатается основным шрифтом.
    """
    pieces: list[tuple[str, bool]] = []
    position = 0
    for match in INLINE_RE.finditer(text):
        if match.start() > position:
            pieces.append((text[position : match.start()], False))
        if match.group("bold") is not None:
            pieces.append((match.group("bold"), True))
        else:
            pieces.append((match.group("code"), False))
        position = match.end()
    if position < len(text):
        pieces.append((text[position:], False))
    return pieces


def is_cyrillic_only(word: str) -> bool:
    """Слово состоит только из русских букв."""
    return bool(word) and all("а" <= char.lower() <= "я" or char.lower() == "ё" for char in word)


def capitalize_first(word: str) -> str:
    """Первая буква прописная, остальные остаются как есть."""
    for index, char in enumerate(word):
        if char.isalpha():
            return f"{word[:index]}{char.upper()}{word[index + 1 :]}"
    return word


def keeps_case(word: str) -> bool:
    """Аббревиатуру или имя собственное не переводим в строчные.

    Источник пишет заголовки главы прописными, поэтому обычные слова
    возвращаются в строчные, а сохраняются только те, что набраны прописными
    и выдают себя за аббревиатуру: содержат не только кириллицу и длиннее трёх
    знаков (CI/CD, REST), целиком латинские (API) или есть в списке
    ABBREVIATIONS (ГОСТ, СУБД).
    """
    core = word.strip("«»\"'()[]{}.,:;!?")
    if not core or not core.isupper():
        return False
    if core in ABBREVIATIONS:
        return True
    if core.isascii() and core.isalpha():
        return True
    return len(core) > 3 and not is_cyrillic_only(core)


def chapter_title(text: str) -> str:
    """Название главы без номера: первая буква прописная, остальные строчные."""
    words = []
    for index, word in enumerate(text.split()):
        if keeps_case(word):
            words.append(word)
        elif index == 0:
            words.append(capitalize_first(word.lower()))
        else:
            words.append(word.lower())
    return " ".join(words)


# --------------------------------------------------------------------------
# Низкоуровневые помощники docx
# --------------------------------------------------------------------------


def set_rfonts(rpr_owner, name: str) -> None:  # noqa: ANN001 - элемент docx
    """Задаёт шрифт для всех наборов символов и убирает тему оформления."""
    rpr = rpr_owner.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.insert(0, rfonts)
    for attr in ("ascii", "hAnsi", "cs", "eastAsia"):
        rfonts.set(qn(f"w:{attr}"), name)
    for attr in ("asciiTheme", "hAnsiTheme", "csTheme", "eastAsiaTheme"):
        key = qn(f"w:{attr}")
        if key in rfonts.attrib:
            del rfonts.attrib[key]


def set_cell_margins(table) -> None:  # noqa: ANN001
    """Сужает поля ячеек: 0,1 см слева и справа, чтобы текст занимал ширину."""
    tbl_pr = table._tbl.tblPr
    margins = OxmlElement("w:tblCellMar")
    for side in ("left", "right"):
        node = OxmlElement(f"w:{side}")
        node.set(qn("w:w"), "57")
        node.set(qn("w:type"), "dxa")
        margins.append(node)
    tbl_pr.insert_element_before(
        margins,
        "w:tblLook",
        "w:tblCaption",
        "w:tblDescription",
        "w:tblPrChange",
    )


def add_field(paragraph, instruction: str, placeholder: str = "") -> None:  # noqa: ANN001
    """Вставляет поле Word (PAGE, TOC) в абзац."""
    begin_run = paragraph.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    begin.set(qn("w:dirty"), "true")
    begin_run._r.append(begin)

    instr_run = paragraph.add_run()
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = instruction
    instr_run._r.append(instr)

    sep_run = paragraph.add_run()
    separator = OxmlElement("w:fldChar")
    separator.set(qn("w:fldCharType"), "separate")
    sep_run._r.append(separator)

    if placeholder:
        paragraph.add_run(placeholder)

    end_run = paragraph.add_run()
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    end_run._r.append(end)


# --------------------------------------------------------------------------
# Сборка документа
# --------------------------------------------------------------------------


def balance_widths(widths: list[float], required: list[float]) -> list[float]:
    """Доводит ширины колонок до минимально нужных, забирая место у соседей.

    Сначала колонки получают долю по объёму текста, затем колонки, которым
    ширины не хватает на самое длинное слово, забирают место у тех, у кого
    есть запас. Так Word не рвёт слова без нужды.
    """
    result = list(widths)
    for _ in range(4):
        needs = [max(0.0, need - width) for width, need in zip(result, required, strict=True)]
        surplus = [max(0.0, width - need) for width, need in zip(result, required, strict=True)]
        total_need = sum(needs)
        total_surplus = sum(surplus)
        if total_need < 1e-9:
            break
        if total_surplus < 1e-9:
            scale = CONTENT_WIDTH.cm / sum(required)
            return [need * scale for need in required]
        taken = min(total_need, total_surplus)
        result = [
            width - taken * extra / total_surplus if extra > 0 else width
            for width, extra in zip(result, surplus, strict=True)
        ]
        result = [
            width + taken * need / total_need for width, need in zip(result, needs, strict=True)
        ]
    return result


class ThesisBuilder:
    """Собирает .docx из блоков markdown."""

    def __init__(self) -> None:
        self.doc = Document()
        self.stats = Stats()
        self._setup_page(self.doc.sections[0])
        self._setup_styles()
        self._title_page()
        self._add_section()
        self._task_page()
        self._add_section()
        self._setup_footers()
        self._contents()

    # -- стили и страница ---------------------------------------------------

    @staticmethod
    def _setup_page(section) -> None:  # noqa: ANN001
        section.page_width = PAGE_WIDTH
        section.page_height = PAGE_HEIGHT
        section.left_margin = MARGIN_LEFT
        section.right_margin = MARGIN_RIGHT
        section.top_margin = MARGIN_TOP
        section.bottom_margin = MARGIN_BOTTOM

    def _add_section(self) -> None:
        self._setup_page(self.doc.add_section(WD_SECTION.NEW_PAGE))

    def _setup_styles(self) -> None:
        styles = self.doc.styles

        normal = styles["Normal"]
        normal.font.name = BODY_FONT
        normal.font.size = BODY_SIZE
        normal.font.color.rgb = RGBColor(0, 0, 0)
        set_rfonts(normal.element, BODY_FONT)
        fmt = normal.paragraph_format
        fmt.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        fmt.first_line_indent = FIRST_LINE
        fmt.left_indent = Cm(0)
        fmt.right_indent = Cm(0)
        fmt.line_spacing = LINE_SPACING
        fmt.space_before = Pt(0)
        fmt.space_after = Pt(0)
        fmt.widow_control = True

        self._setup_heading("Heading 1", centered=True, page_break=True)
        self._setup_heading("Heading 2", centered=False, page_break=False)
        self._setup_heading("Heading 3", centered=False, page_break=False)
        self._setup_chapter_heading()
        self._setup_structural_heading()
        self._setup_toc_styles()

    def _setup_chapter_heading(self) -> None:
        """Заголовок главы: с абзацного отступа, по ширине, без точки.

        Методичка ПМЭП 2025: прописными и по центру печатают только структурные
        элементы, название главы идёт с абзацного отступа, по ширине, полужирным,
        с прописной первой буквы.
        """
        style = self.doc.styles.add_style(CHAPTER_STYLE, WD_STYLE_TYPE.PARAGRAPH)
        style.base_style = self.doc.styles["Heading 1"]
        fmt = style.paragraph_format
        fmt.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        fmt.first_line_indent = FIRST_LINE
        fmt.page_break_before = True

    def _setup_structural_heading(self) -> None:
        """Заголовок «СОДЕРЖАНИЕ»: оформление Heading 1, но без записи в оглавление.

        Word строит TOC по уровням структуры стиля, прямое переопределение
        уровня не учитывает, поэтому нужен отдельный стиль с уровнем 9.
        """
        style = self.doc.styles.add_style(STRUCTURAL_STYLE, WD_STYLE_TYPE.PARAGRAPH)
        style.base_style = self.doc.styles["Heading 1"]
        # Секция уже начинается с новой страницы, отдельный разрыв не нужен.
        style.paragraph_format.page_break_before = False
        ppr = style.element.get_or_add_pPr()
        level = OxmlElement("w:outlineLvl")
        level.set(qn("w:val"), "9")
        ppr.append(level)

    def _setup_toc_styles(self) -> None:
        """Стили строк оглавления: одинарный интервал, отточие до номера.

        Word при построении оглавления подменяет эти стили своими встроенными
        определениями, поэтому окончательное оформление задаётся ещё раз в
        самом Word перед обновлением поля (см. configure_toc_styles).
        """
        for level, indent in ((1, Cm(0)), (2, Cm(1.0))):
            style = self.doc.styles.add_style(f"toc {level}", WD_STYLE_TYPE.PARAGRAPH)
            style.font.name = BODY_FONT
            style.font.size = BODY_SIZE
            style.font.bold = False
            set_rfonts(style.element, BODY_FONT)
            fmt = style.paragraph_format
            fmt.alignment = WD_ALIGN_PARAGRAPH.LEFT
            fmt.left_indent = indent
            fmt.first_line_indent = Cm(0)
            fmt.line_spacing = 1.0
            fmt.space_before = Pt(2)
            fmt.space_after = Pt(0)
            fmt.tab_stops.add_tab_stop(CONTENT_WIDTH, WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS)

    def _setup_heading(self, name: str, *, centered: bool, page_break: bool) -> None:
        style = self.doc.styles[name]
        style.font.name = BODY_FONT
        style.font.size = BODY_SIZE
        style.font.bold = True
        style.font.italic = False
        style.font.color.rgb = RGBColor(0, 0, 0)
        set_rfonts(style.element, BODY_FONT)
        fmt = style.paragraph_format
        fmt.alignment = WD_ALIGN_PARAGRAPH.CENTER if centered else WD_ALIGN_PARAGRAPH.JUSTIFY
        fmt.first_line_indent = Cm(0) if centered else FIRST_LINE
        fmt.left_indent = Cm(0)
        fmt.right_indent = Cm(0)
        fmt.line_spacing = LINE_SPACING
        fmt.space_before = Pt(0)
        fmt.space_after = Pt(0)
        fmt.page_break_before = page_break
        fmt.keep_with_next = True
        fmt.keep_together = True

    def _setup_footers(self) -> None:
        """Титул и задание без номера, номер страницы только в основной секции.

        У первых двух секций свой пустой колонтитул, не связанный с остальными.
        Кроме того, у титула включён «особый колонтитул первой страницы»: так
        номер не появится, даже если основная секция когда-нибудь начнётся
        с первой страницы.
        """
        for section in self.doc.sections[:2]:
            footer = section.footer
            footer.is_linked_to_previous = False
            for paragraph in footer.paragraphs:
                paragraph.paragraph_format.first_line_indent = Cm(0)
                paragraph.paragraph_format.line_spacing = 1.0

        title_section = self.doc.sections[0]
        title_section.different_first_page_header_footer = True
        first_footer = title_section.first_page_footer
        first_footer.is_linked_to_previous = False
        for paragraph in first_footer.paragraphs:
            paragraph.paragraph_format.first_line_indent = Cm(0)
            paragraph.paragraph_format.line_spacing = 1.0

        self._footer_numbering(self.doc.sections[-1])

    def _footer_numbering(self, section) -> None:  # noqa: ANN001
        section.footer.is_linked_to_previous = False
        paragraph = section.footer.paragraphs[0]
        fmt = paragraph.paragraph_format
        fmt.alignment = WD_ALIGN_PARAGRAPH.CENTER
        fmt.first_line_indent = Cm(0)
        fmt.left_indent = Cm(0)
        fmt.space_before = Pt(0)
        fmt.space_after = Pt(0)
        fmt.line_spacing = 1.0
        add_field(paragraph, " PAGE ")
        for run in paragraph.runs:
            self._style_run(run, size=BODY_SIZE)

    # -- элементы -----------------------------------------------------------

    def _style_run(  # noqa: ANN001
        self,
        run,
        *,
        size=None,
        bold: bool = False,
        font: str = BODY_FONT,
    ) -> None:
        run.font.name = font
        run.font.size = size or BODY_SIZE
        if bold:
            run.bold = True
        set_rfonts(run._element, font)

    def _add_runs(  # noqa: ANN001
        self,
        paragraph,
        text: str,
        *,
        size=None,
        bold: bool = False,
        font: str = BODY_FONT,
    ) -> None:
        for piece, piece_bold in split_inline(text):
            run = paragraph.add_run(piece)
            self._style_run(run, size=size, bold=bold or piece_bold, font=font)

    def _plain_paragraph(  # noqa: ANN001
        self,
        alignment=WD_ALIGN_PARAGRAPH.JUSTIFY,
        line_spacing=LINE_SPACING,
        space_before=ZERO,
        space_after=ZERO,
    ):
        paragraph = self.doc.add_paragraph()
        fmt = paragraph.paragraph_format
        fmt.alignment = alignment
        fmt.first_line_indent = Cm(0)
        fmt.left_indent = Cm(0)
        fmt.right_indent = Cm(0)
        fmt.line_spacing = line_spacing
        fmt.space_before = space_before
        fmt.space_after = space_after
        return paragraph

    # -- титульный лист и задание ------------------------------------------

    def _title_line(  # noqa: ANN001
        self,
        text: str,
        *,
        bold: bool = False,
        size=BODY_SIZE,
        space_before=ZERO,
        space_after=ZERO,
    ):
        paragraph = self._plain_paragraph(
            WD_ALIGN_PARAGRAPH.CENTER,
            line_spacing=1.0,
            space_before=space_before,
            space_after=space_after,
        )
        run = paragraph.add_run(text)
        self._style_run(run, size=size, bold=bold)
        return paragraph

    def _title_page(self) -> None:
        title = self._title_line
        title("МИНИСТЕРСТВО НАУКИ И ВЫСШЕГО ОБРАЗОВАНИЯ РОССИЙСКОЙ ФЕДЕРАЦИИ", size=Pt(12))
        title(
            "Федеральное государственное бюджетное образовательное учреждение высшего образования",
            size=Pt(12),
        )
        title("«Уфимский государственный нефтяной технический университет»", size=Pt(12))
        title(
            "Кафедра проектного менеджмента и экономики предпринимательства",
            size=Pt(12),
            space_after=Pt(24),
        )
        title("ВЫПУСКНАЯ КВАЛИФИКАЦИОННАЯ РАБОТА", bold=True, size=Pt(16), space_before=Pt(12))
        title("на тему:", space_before=Pt(12))
        title(
            "«Автоматизированная система контроля безопасности кода в конвейере CI/CD»",
            bold=True,
            space_before=Pt(6),
        )
        title(
            "Направление подготовки 09.03.03 «Прикладная информатика»",
            space_before=Pt(24),
            space_after=Pt(24),
        )
        self._form_line("Студент группы БИЦз-22-01 Ахметжанов А. Р.")
        self._form_line("Руководитель", space_before=Pt(12))
        self._title_line("Уфа", space_before=Pt(360))
        self._title_line("2026")

    def _form_line(self, label: str, *, space_before=ZERO):  # noqa: ANN001
        paragraph = self._plain_paragraph(
            WD_ALIGN_PARAGRAPH.LEFT,
            line_spacing=1.0,
            space_before=space_before,
        )
        paragraph.paragraph_format.tab_stops.add_tab_stop(
            CONTENT_WIDTH, WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.LINES
        )
        run = paragraph.add_run(label)
        self._style_run(run)
        tab_run = paragraph.add_run("\t")
        self._style_run(tab_run)
        return paragraph

    def _ruled_line(self) -> None:
        paragraph = self._plain_paragraph(WD_ALIGN_PARAGRAPH.LEFT, line_spacing=1.0)
        paragraph.paragraph_format.tab_stops.add_tab_stop(
            CONTENT_WIDTH, WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.LINES
        )
        run = paragraph.add_run("\t")
        self._style_run(run)

    def _signature_line(self, label: str) -> None:
        paragraph = self._plain_paragraph(
            WD_ALIGN_PARAGRAPH.LEFT, line_spacing=1.0, space_before=Pt(18)
        )
        stops = paragraph.paragraph_format.tab_stops
        stops.add_tab_stop(Cm(9.5), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.LINES)
        stops.add_tab_stop(CONTENT_WIDTH, WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.LINES)
        for piece in (f"{label} ", "\t", "/", "\t", "/"):
            run = paragraph.add_run(piece)
            self._style_run(run)

    def _task_page(self) -> None:
        self._title_line(
            "МИНИСТЕРСТВО НАУКИ И ВЫСШЕГО ОБРАЗОВАНИЯ РОССИЙСКОЙ ФЕДЕРАЦИИ",
            size=Pt(12),
        )
        self._title_line(
            "Федеральное государственное бюджетное образовательное учреждение высшего образования",
            size=Pt(12),
        )
        self._title_line("«Уфимский государственный нефтяной технический университет»", size=Pt(12))
        self._title_line(
            "Кафедра проектного менеджмента и экономики предпринимательства",
            size=Pt(12),
            space_after=Pt(18),
        )
        self._title_line("ЗАДАНИЕ", bold=True)
        self._title_line("на выполнение выпускной квалификационной работы", space_after=Pt(18))
        self._form_line("Студент  Ахметжанов Арслан Ринатович")
        self._form_line("Группа  БИЦз-22-01", space_before=Pt(12))
        self._form_line(
            "Тема  Автоматизированная система контроля безопасности кода "
            "в конвейере CI/CD",
            space_before=Pt(12),
        )
        self._ruled_line()
        self._form_line("Исходные данные ", space_before=Pt(12))
        for _ in range(3):
            self._ruled_line()
        self._form_line("Содержание работы ", space_before=Pt(12))
        for _ in range(8):
            self._ruled_line()
        self._form_line("Срок сдачи ", space_before=Pt(12))
        self._signature_line("Студент")
        self._signature_line("Руководитель")
        self._signature_line("Задание принял к исполнению")

    # -- содержание ---------------------------------------------------------

    def _contents(self) -> None:
        paragraph = self.doc.add_paragraph(style=STRUCTURAL_STYLE)
        self._add_runs(paragraph, "СОДЕРЖАНИЕ", bold=True)
        self.stats.headings += 1
        self._empty_heading_gap()
        toc = self._plain_paragraph(WD_ALIGN_PARAGRAPH.LEFT, line_spacing=LINE_SPACING)
        add_field(toc, ' TOC \\o "1-2" \\h \\z \\u ', "Содержание обновляется по F9.")

    # -- заголовки и текст --------------------------------------------------

    def _heading(self, level: int, text: str):  # noqa: ANN001
        clean = text.strip().rstrip(".")
        if level != 1:
            style = "Heading 2" if level == 2 else "Heading 3"
            paragraph = self.doc.add_paragraph(style=style)
            self._add_runs(paragraph, clean, bold=True)
        elif (match := CHAPTER_RE.match(clean)) is not None:
            number, title = match.group(1), match.group(2)
            paragraph = self.doc.add_paragraph(style=CHAPTER_STYLE)
            self._add_runs(paragraph, f"{number} {chapter_title(title)}", bold=True)
        else:
            paragraph = self.doc.add_paragraph(style="Heading 1")
            self._add_runs(paragraph, clean.upper(), bold=True)
        self.stats.headings += 1
        self._empty_heading_gap()
        return paragraph

    def _empty_heading_gap(self) -> None:
        """Одна пустая строка с одинарным интервалом после заголовка."""
        self._plain_paragraph(WD_ALIGN_PARAGRAPH.JUSTIFY, line_spacing=1.0)

    def _paragraph(self, text: str, *, gap: bool = False) -> None:
        paragraph = self.doc.add_paragraph()
        if gap:
            paragraph.paragraph_format.space_before = Pt(6)
        self._add_runs(paragraph, text)
        self.stats.paragraphs += 1

    def _list_item(self, text: str, *, bullet: bool) -> None:
        # Номер или маркер остаётся в начале строки, абзацный отступ обычный:
        # отрицательный отступ проверка ГОСТ не принимает.
        paragraph = self.doc.add_paragraph()
        fmt = paragraph.paragraph_format
        fmt.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        fmt.left_indent = Cm(0)
        fmt.first_line_indent = FIRST_LINE
        fmt.line_spacing = LINE_SPACING
        fmt.space_before = Pt(0)
        fmt.space_after = Pt(0)
        self._add_runs(paragraph, f"– {text}" if bullet else text)
        self.stats.paragraphs += 1

    def _table_caption(self, text: str) -> None:
        paragraph = self._plain_paragraph(
            WD_ALIGN_PARAGRAPH.LEFT,
            line_spacing=1.0,
            space_before=Pt(6),
        )
        paragraph.paragraph_format.keep_with_next = True
        self._add_runs(paragraph, text.strip().rstrip("."))

    def _figure_caption(self, text: str) -> None:
        paragraph = self._plain_paragraph(
            WD_ALIGN_PARAGRAPH.CENTER,
            line_spacing=1.0,
            space_before=Pt(6),
        )
        self._add_runs(paragraph, text.strip().rstrip("."))

    def _table(self, block: Block) -> None:
        rows = block.cells
        if not rows:
            return
        columns = max(len(row) for row in rows)
        table = self.doc.add_table(rows=len(rows), cols=columns)
        table.style = self.doc.styles["Table Grid"]
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        table.autofit = False
        set_cell_margins(table)
        widths = self._column_widths(block, columns)
        for index, width in enumerate(widths):
            table.columns[index].width = width
        for row_index, row in enumerate(rows):
            for column_index in range(columns):
                text = row[column_index] if column_index < len(row) else ""
                cell = table.cell(row_index, column_index)
                cell.width = widths[column_index]
                paragraph = cell.paragraphs[0]
                fmt = paragraph.paragraph_format
                fmt.alignment = self._cell_alignment(block, column_index, row_index)
                fmt.first_line_indent = Cm(0)
                fmt.left_indent = Cm(0)
                fmt.right_indent = Cm(0)
                fmt.line_spacing = 1.0
                fmt.space_before = Pt(0)
                fmt.space_after = Pt(0)
                self._add_runs(
                    paragraph,
                    text,
                    size=TABLE_SIZE,
                    bold=row_index == 0,
                )
        header = table.rows[0]
        header_props = header._tr.get_or_add_trPr()
        repeat = OxmlElement("w:tblHeader")
        repeat.set(qn("w:val"), "true")
        header_props.append(repeat)
        self.stats.tables += 1

    @staticmethod
    def _column_widths(block: Block, columns: int) -> list[int]:
        """Ширины колонок: по длине текста, но не уже самого длинного слова.

        Доли считаются по средней длине содержимого, затем каждая колонка
        расширяется до ширины самого длинного слова, чтобы Word не рвал слова
        внутри ячейки. Свободное место распределяется пропорционально долям.
        """
        shares: list[float] = []
        required: list[float] = []
        for column in range(columns):
            cells = [row[column] for row in block.cells if column < len(row)]
            mean = sum(len(cell) for cell in cells) / len(cells) if cells else 6.0
            align = block.aligns[column] if column < len(block.aligns) else "left"
            shares.append(max(mean, 3.0 if align == "right" else 6.0))
            need = 0.0
            for row_index, row in enumerate(block.cells):
                cell = row[column] if column < len(row) else ""
                factor = BOLD_CHAR_WIDTH_CM if row_index == 0 else CHAR_WIDTH_CM
                longest = max((len(word) for word in cell.split()), default=0)
                need = max(need, longest * factor + CELL_PADDING_CM)
            required.append(max(need, 1.4))
        total_share = sum(shares)
        widths = [CONTENT_WIDTH.cm * share / total_share for share in shares]
        widths = balance_widths(widths, required)
        return [Cm(width) for width in widths]

    @staticmethod
    def _cell_alignment(block: Block, column: int, row: int):  # noqa: ANN001
        if row == 0:
            return WD_ALIGN_PARAGRAPH.CENTER
        align = block.aligns[column] if column < len(block.aligns) else "left"
        if align == "right":
            return WD_ALIGN_PARAGRAPH.RIGHT
        if align == "center":
            return WD_ALIGN_PARAGRAPH.CENTER
        return WD_ALIGN_PARAGRAPH.LEFT

    def _figure(self, block: Block, source: Path) -> bool:
        path = (source.parent / block.image_path).resolve()
        if not path.is_file():
            self.stats.warnings.append(f"{source.name}: нет файла рисунка {block.image_path}")
            return False
        try:
            image = DocxImage.from_file(str(path))
        except Exception as exc:  # noqa: BLE001 - любой битый файл не должен ронять сборку
            self.stats.warnings.append(f"{source.name}: не читается {block.image_path}: {exc}")
            return False
        width_cm = image.px_width / (image.horz_dpi or 72) * 2.54
        height_cm = image.px_height / (image.vert_dpi or 72) * 2.54
        scale = min(
            1.0,
            MAX_FIGURE_WIDTH.cm / width_cm,
            MAX_FIGURE_HEIGHT.cm / height_cm,
        )
        paragraph = self._plain_paragraph(
            WD_ALIGN_PARAGRAPH.CENTER, line_spacing=1.0, space_before=Pt(6)
        )
        paragraph.paragraph_format.keep_with_next = True
        paragraph.add_run().add_picture(
            str(path), width=Cm(width_cm * scale), height=Cm(height_cm * scale)
        )
        self.stats.figures += 1
        return True

    def _code(self, lines: list[str]) -> None:
        # Листинг печатается тем же шрифтом и с тем же отступом, что и текст:
        # моноширинный кегль 10 пт проверка ГОСТ не принимает.
        for line in lines:
            paragraph = self._plain_paragraph(WD_ALIGN_PARAGRAPH.LEFT, line_spacing=LINE_SPACING)
            paragraph.paragraph_format.first_line_indent = FIRST_LINE
            run = paragraph.add_run(line)
            self._style_run(run, size=CODE_SIZE)

    # -- вывод блоков -------------------------------------------------------

    def render(self, blocks: list[Block], source: Path) -> None:
        index = 0
        gap = False
        while index < len(blocks):
            block = blocks[index]
            following = blocks[index + 1] if index + 1 < len(blocks) else None

            if (
                block.kind == "para"
                and TABLE_CAPTION_RE.match(block.text)
                and following is not None
                and following.kind == "table"
            ):
                self._table_caption(block.text)
                self._table(following)
                index += 2
                gap = True
                continue

            if (
                block.kind == "figure"
                and following is not None
                and following.kind == "para"
                and FIGURE_CAPTION_RE.match(following.text)
            ):
                if self._figure(block, source):
                    self._figure_caption(following.text)
                    gap = True
                index += 2
                continue

            if block.kind == "para":
                self._paragraph(block.text, gap=gap)
                gap = False
            else:
                self._render_one(block, source)
                gap = block.kind == "table"
            index += 1

    def _render_one(self, block: Block, source: Path) -> None:
        if block.kind == "heading":
            self._heading(block.level, block.text)
        elif block.kind == "para":
            self._paragraph(block.text)
        elif block.kind == "item":
            self._list_item(block.text, bullet=False)
        elif block.kind == "bullet":
            self._list_item(re.sub(BULLET_RE, "", block.text), bullet=True)
        elif block.kind == "code":
            self._code(block.lines)
        elif block.kind == "table":
            self._table(block)
        elif block.kind == "figure":
            if not self._figure(block, source):
                return
            self.stats.warnings.append(f"{source.name}: рисунок без подписи")

    # -- разделы ------------------------------------------------------------

    def render_sources(self, blocks: list[Block], path: Path) -> None:
        self._heading(1, SOURCES_HEADING)
        skipped = 0
        for block in blocks:
            if block.kind == "heading":
                if SOURCES_STOP_MARKER in block.text.lower():
                    break
                continue
            if block.kind == "item":
                self._list_item(block.text, bullet=False)
                # Список источников по ГОСТ выравнивают по левому краю: в строках
                # с длинными URL выравнивание по ширине растягивает пробелы.
                self.doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.LEFT
                self.stats.sources += 1
                continue
            skipped += 1
        if skipped:
            self.stats.warnings.append(
                f"{path.name}: пропущено пояснений плана источников: {skipped}"
            )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.doc.save(str(path))


# --------------------------------------------------------------------------
# Проверка готового документа
# --------------------------------------------------------------------------


def emu_equal(value: int | None, expected: int, tolerance: int = 500) -> bool:
    return value is not None and abs(int(value) - int(expected)) <= tolerance


def style_chain(style):  # noqa: ANN001, ANN202
    """Стиль и все его родители по basedOn."""
    while style is not None:
        yield style
        style = style.base_style


def effective(paragraph, attribute: str):  # noqa: ANN001
    """Значение оформления абзаца с учётом стиля и цепочки basedOn.

    python-docx читает только прямое форматирование абзаца; Word при
    сохранении вычищает из стиля значения, совпадающие с родительским,
    поэтому значения берутся по цепочке.
    """
    value = getattr(paragraph.paragraph_format, attribute)
    if value is not None:
        return value
    for style in style_chain(paragraph.style):
        value = getattr(style.paragraph_format, attribute)
        if value is not None:
            return value
    return None


def paragraph_bold(paragraph) -> bool:  # noqa: ANN001
    """Полужирный ли абзац: явно в тексте или по стилю."""
    if any(run.bold for run in paragraph.runs if run.text.strip()):
        return True
    return any(style.font.bold for style in style_chain(paragraph.style))


def check(condition: bool, message: str, problems: list[str]) -> None:
    if not condition:
        problems.append(message)


def heading_problems(doc, problems: list[str]) -> None:  # noqa: ANN001
    structural = []
    chapters = []
    for paragraph in doc.paragraphs:
        names = [style.name for style in style_chain(paragraph.style)]
        if CHAPTER_STYLE in names:
            chapters.append(paragraph)
        elif "Heading 1" in names:
            structural.append(paragraph)
    second = [p for p in doc.paragraphs if p.style.name == "Heading 2"]
    check(bool(structural), "нет структурных заголовков (Heading 1)", problems)
    check(bool(chapters), "нет заголовков глав", problems)
    check(bool(second), "нет заголовков со стилем Heading 2", problems)

    for paragraph in structural:
        text = paragraph.text.strip()
        check(text == text.upper(), f"структурный заголовок не прописными: {text[:40]}", problems)
        check(
            effective(paragraph, "alignment") == WD_ALIGN_PARAGRAPH.CENTER,
            f"структурный заголовок не по центру: {text[:40]}",
            problems,
        )
        check(
            emu_equal(effective(paragraph, "first_line_indent"), 0),
            f"у структурного заголовка есть абзацный отступ: {text[:40]}",
            problems,
        )
        # «СОДЕРЖАНИЕ» открывает секцию, отдельный разрыв ему не нужен.
        check(
            effective(paragraph, "page_break_before") is True or text == CONTENTS_TITLE,
            f"структурный заголовок без разрыва страницы: {text[:40]}",
            problems,
        )
        check(
            text and not text.endswith("."),
            f"точка в конце структурного заголовка: {text[:40]}",
            problems,
        )
        check(
            paragraph_bold(paragraph),
            f"структурный заголовок не полужирный: {text[:40]}",
            problems,
        )

    for paragraph in chapters:
        text = paragraph.text.strip()
        match = CHAPTER_RE.match(text)
        check(match is not None, f"заголовок главы без номера: {text[:40]}", problems)
        if match is not None:
            check(
                match.group(2) == chapter_title(match.group(2).upper()),
                f"регистр названия главы: {text[:40]}",
                problems,
            )
        check(
            effective(paragraph, "alignment") == WD_ALIGN_PARAGRAPH.JUSTIFY,
            f"заголовок главы не по ширине: {text[:40]}",
            problems,
        )
        check(
            emu_equal(effective(paragraph, "first_line_indent"), FIRST_LINE),
            f"у заголовка главы не отступ 1,25 см: {text[:40]}",
            problems,
        )
        check(
            effective(paragraph, "page_break_before") is True,
            f"заголовок главы без разрыва страницы: {text[:40]}",
            problems,
        )
        check(
            text and not text.endswith("."),
            f"точка в конце заголовка главы: {text[:40]}",
            problems,
        )
        check(paragraph_bold(paragraph), f"заголовок главы не полужирный: {text[:40]}", problems)

    for paragraph in second:
        text = paragraph.text.strip()
        check(
            emu_equal(effective(paragraph, "first_line_indent"), FIRST_LINE),
            f"у Heading 2 не отступ 1,25 см: {text[:40]}",
            problems,
        )
        check(
            effective(paragraph, "alignment") == WD_ALIGN_PARAGRAPH.JUSTIFY,
            f"Heading 2 не по ширине: {text[:40]}",
            problems,
        )
        check(not text.endswith("."), f"точка в конце Heading 2: {text[:40]}", problems)


def indent_problems(doc, problems: list[str]) -> None:  # noqa: ANN001
    """Отрицательных отступов быть не должно: они дают висячий номер списка."""
    for paragraph in doc.paragraphs:
        indent = paragraph.paragraph_format.first_line_indent
        if indent is not None and int(indent) < 0:
            problems.append(f"отрицательный отступ {indent.cm:.2f} см: {paragraph.text[:50]}")


def font_problems(doc, problems: list[str]) -> None:  # noqa: ANN001
    """В документе один шрифт: Times New Roman, в том числе в листингах."""
    for paragraph in doc.paragraphs:
        for run in paragraph.runs:
            if not run.text.strip():
                continue
            if run.font.name not in (None, BODY_FONT):
                problems.append(f"шрифт {run.font.name} вместо {BODY_FONT}: {run.text[:40]}")
                break


def markdown_leftovers(doc, problems: list[str]) -> None:  # noqa: ANN001
    for paragraph in doc.paragraphs:
        text = paragraph.text.strip()
        if not text:
            continue
        for marker in ("#", "|", "**", "```"):
            if text.startswith(marker):
                problems.append(f"остаток markdown «{marker}»: {text[:60]}")
                break
        if "`" in text:
            problems.append(f"обратные кавычки в тексте: {text[:60]}")
        if "**" in text:
            problems.append(f"двойные звёздочки в тексте: {text[:60]}")


def verify(path: Path, expected_tables: int, expected_figures: int) -> list[str]:
    doc = Document(str(path))
    problems: list[str] = []

    check(len(doc.sections) == 3, f"секций {len(doc.sections)}, ожидалось 3", problems)
    for index, section in enumerate(doc.sections, start=1):
        check(
            emu_equal(section.page_width, PAGE_WIDTH)
            and emu_equal(section.page_height, PAGE_HEIGHT),
            f"секция {index}: не А4",
            problems,
        )
        check(emu_equal(section.left_margin, MARGIN_LEFT), f"секция {index}: левое поле", problems)
        check(
            emu_equal(section.right_margin, MARGIN_RIGHT), f"секция {index}: правое поле", problems
        )
        check(emu_equal(section.top_margin, MARGIN_TOP), f"секция {index}: верхнее поле", problems)
        check(
            emu_equal(section.bottom_margin, MARGIN_BOTTOM),
            f"секция {index}: нижнее поле",
            problems,
        )

    normal = doc.styles["Normal"]
    check(normal.font.name == BODY_FONT, f"Normal: шрифт {normal.font.name}", problems)
    check(normal.font.size == BODY_SIZE, f"Normal: размер {normal.font.size}", problems)
    fmt = normal.paragraph_format
    check(fmt.line_spacing == LINE_SPACING, f"Normal: интервал {fmt.line_spacing}", problems)
    check(emu_equal(fmt.first_line_indent, FIRST_LINE), "Normal: отступ не 1,25 см", problems)
    check(fmt.alignment == WD_ALIGN_PARAGRAPH.JUSTIFY, "Normal: не по ширине", problems)
    check(fmt.space_after == Emu(0), "Normal: интервал после абзаца не 0", problems)

    heading_problems(doc, problems)
    indent_problems(doc, problems)
    font_problems(doc, problems)
    markdown_leftovers(doc, problems)

    tables = len(doc.tables)
    check(tables == expected_tables, f"таблиц {tables} вместо {expected_tables}", problems)
    shapes = len(doc.inline_shapes)
    check(shapes == expected_figures, f"рисунков {shapes} вместо {expected_figures}", problems)

    xml = doc.element.xml
    check('TOC \\o "1-2"' in xml, "в документе нет поля TOC", problems)

    main_footer = doc.sections[2].footer
    check(
        not main_footer.is_linked_to_previous,
        "в основной секции нет своего колонтитула",
        problems,
    )
    check("PAGE" in main_footer._element.xml, "в колонтитуле нет поля PAGE", problems)
    for index in (0, 1):
        section = doc.sections[index]
        if not section.footer.is_linked_to_previous:
            check(
                "PAGE" not in section.footer._element.xml,
                f"секция {index + 1}: номер страницы печатается",
                problems,
            )
    return problems


# --------------------------------------------------------------------------
# Word: обновление содержания, PDF, число страниц
# --------------------------------------------------------------------------


def configure_toc_styles(document) -> bool:  # noqa: ANN001
    """Ставит строкам оглавления одинарный интервал без отбивки.

    Своё оформление стилей TOC 1 и TOC 2 Word при построении оглавления
    заменяет встроенным, поэтому правка делается в самом Word до обновления
    поля. Иначе содержание занимает две страницы вместо одной.
    """
    configured = False
    for index in range(1, document.Styles.Count + 1):
        style = document.Styles.Item(index)
        if TOC_STYLE_RE.search(str(style.NameLocal).lower()):
            fmt = style.ParagraphFormat
            fmt.LineSpacingRule = 0  # wdLineSpaceSingle
            fmt.SpaceBefore = 0
            fmt.SpaceAfter = 0
            configured = True
    return configured


def export_pdf_with_word(docx_path: Path) -> tuple[Path | None, int | None, str | None]:
    try:
        import win32com.client  # noqa: PLC0415
    except ImportError:
        return (
            None,
            None,
            (
                "pywin32 не установлен, PDF и число страниц не получены. "
                "Повторить с: uv run --with python-docx --with pywin32 ..."
            ),
        )

    pdf_path = docx_path.with_suffix(".pdf")
    word = None
    document = None
    try:
        word = win32com.client.DispatchEx("Word.Application")
        word.Visible = False
        word.DisplayAlerts = 0
        document = word.Documents.Open(str(docx_path), ReadOnly=False, AddToRecentFiles=False)
        if not configure_toc_styles(document):
            print("[i] стили оглавления не найдены, содержание останется в интервале 1,5")
        document.Fields.Update()
        for toc in document.TablesOfContents:
            toc.Update()
        pages = int(document.ComputeStatistics(2))
        document.Save()
        document.ExportAsFixedFormat(str(pdf_path), 17)
        return pdf_path, pages, None
    except Exception as exc:  # noqa: BLE001 - Word падает по-разному
        return None, None, f"Word не смог собрать PDF: {exc}"
    finally:
        if document is not None:
            document.Close(False)
        if word is not None:
            word.Quit()


# --------------------------------------------------------------------------
# Точка входа
# --------------------------------------------------------------------------


def build() -> tuple[Path, Stats]:
    builder = ThesisBuilder()
    for name, kind in SECTIONS:
        path = SRC_DIR / name
        if not path.is_file():
            builder.stats.skipped_files.append(name)
            builder.stats.warnings.append(f"{name}: файл не найден, раздел пропущен")
            continue
        blocks = parse_markdown(path.read_text(encoding="utf-8"))
        print(f"[+] {name}: блоков {len(blocks)}")
        if kind == "источники":
            builder.render_sources(blocks, path)
        else:
            builder.render(blocks, path)
    output = OUT_DIR / OUTPUT_NAME
    builder.save(output)
    return output, builder.stats


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")

    output, stats = build()
    print()
    print(f"Документ: {output}")
    print(f"Абзацев: {len(Document(str(output)).paragraphs)}")
    print(f"Таблиц: {stats.tables}")
    print(f"Рисунков: {stats.figures}")
    print(f"Заголовков: {stats.headings}")
    print(f"Источников в списке: {stats.sources}")
    if stats.skipped_files:
        print(f"Пропущены файлы: {', '.join(stats.skipped_files)}")
    for warning in stats.warnings:
        print(f"[!] {warning}")

    pdf_path, pages, word_note = export_pdf_with_word(output)
    if word_note:
        print(f"[i] {word_note}")
    if pdf_path is not None and pages is not None:
        print(f"PDF: {pdf_path} — {pages} страниц (подсчёт Word)")

    problems = verify(output, stats.tables, stats.figures)
    print()
    if problems:
        print("Проверка документа: ошибки")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print("Проверка документа: всё сходится (поля, шрифт, интервал, стили, таблицы, рисунки)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
