"""Deterministic PII detectors (rule-based, no ML): phone / 18-digit ID / names / CN addresses.

Public API:
  detect(text) -> list[dict(type, value, start, end)]
      types: phone, idcard, name, address. Phone values are normalized to 11 digits,
      ID card values to 18 chars (checksum-validated, X upper-cased), name/address
      values are the matched span text.
  mask(value, type) -> str   (138****8000, 王**, 110105********002X, 上海****)
  tokenize(text) -> {"text": placeholders-replaced text, "entities": [...]} via app.vault
"""
import re
from datetime import date

from . import vault

PHONE_RE = re.compile(r"(?<!\d)(?:\+?86[-\s]?)?(1[3-9]\d)[-\s]?(\d{4})[-\s]?(\d{4})(?!\d)")
IDCARD_RE = re.compile(r"(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?![\dXx])")

_ID_W = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_C = "10X98765432"


def id_checksum_ok(s):
    """Validate 18-digit mainland ID card: birth date + GB 11643-1999 checksum."""
    if len(s) != 18 or not s[:17].isdigit():
        return False
    try:
        date(int(s[6:10]), int(s[10:12]), int(s[12:14]))
    except ValueError:
        return False
    total = sum(int(c) * w for c, w in zip(s[:17], _ID_W))
    return _ID_C[total % 11] == s[17].upper()


# --- names -----------------------------------------------------------------
_SUR = "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦傅方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤"
_COMPOUND = ("欧阳|司马|上官|诸葛|东方|皇甫|尉迟|公孙|慕容|令狐|宇文|长孙|夏侯|司徒|司空|独孤|南宫|西门|东郭|百里|呼延|轩辕|端木|拓跋|钟离|申屠|闻人|赫连|澹台|宗政|濮阳|公冶|太叔|仲孙|鲜于|闾丘|巫马|公西|乐正|谷梁|漆雕|夹谷|子车|颛孙|壤驷|公良")
_GIVEN = "小三四五伟芳娜秀英敏静丽强磊军洋勇艳杰娟涛明超霞平刚桂兰萍红梅玲燕文斌宇浩轩涵欣怡梓晨阳峰鹏飞龙鑫健凯俊帆雪慧颖洁婷琳佳思雨子志建国华玉春秋海波宁翔辉亮旭昊然睿哲瑞泽铭彦辰逸潇梦瑶琪萱彤妍婉淑贞巧月云彩凤琴珍宝翠"
_NAME = r"(?:(?:" + _COMPOUND + r")[" + _GIVEN + r"]{1,2}|[" + _SUR + r"][" + _GIVEN + r"]{1,2})"
NAME_CUE_RE = re.compile(r"(?:姓名|名字|联系人|联系|申请人|收件人|我叫|我是|本人|客户)\s*[:：]?\s*(" + _NAME + r")")
NAME_TITLE_RE = re.compile(r"([" + _SUR + r"])(?:先生|女士|小姐|师傅|阿姨|大爷|大叔|大哥|大姐)")
NAME3_RE = re.compile(r"(?:(?:" + _COMPOUND + r")[" + _GIVEN + r"]{1,2}|[" + _SUR + r"][" + _GIVEN + r"]{2})")
NAME2_RE = re.compile(r"[" + _SUR + r"][" + _GIVEN + r"]")
_NAME2_PREV_OK = set("和与跟同叫找让请给、，。；： ！？")
_NAME2_NEXT_OK = set("和与跟同说的在是已将来去今明早晚也都就还、，。；： ！？")
LAOXIAO_RE = re.compile(r"[老小](?:王|李|张|刘|陈|杨|赵|黄|周|吴|徐|孙|朱|胡|郭|何|高|林|罗)")
_LAO_PREV_OK = set("和与跟同叫找让请给、，。；： ")
_LAO_NEXT_OK = set("和与跟同说的在是已将来去今明早晚也都就还、，。；： ！？")


def _laoxiao_ok(text, start, end):
    prev_ok = start == 0 or not ("\u4e00" <= text[start - 1] <= "\u9fa5") or text[start - 1] in _LAO_PREV_OK
    next_ok = end == len(text) or not ("\u4e00" <= text[end] <= "\u9fa5") or text[end] in _LAO_NEXT_OK
    return prev_ok and next_ok


_NAME_WORD_BLACKLIST = {
    "张罗", "王子", "李子", "孙子", "杨梅", "朱红", "夏天", "春秋", "高峰", "高强", "高明",
    "方正", "林海", "黎明", "沈阳", "江南", "江山", "范文", "孔子", "孟子", "向阳", "白雪",
    "金秋", "金玉", "叶子", "夏秋", "阳光", "月牙", "周末",
}
_FT = r"(?:[A-Z][a-z]{1,14}|O'[A-Z][a-z]+)(?:[-'][A-Z]?[a-z]{1,14})?"
FOREIGN_RE = re.compile(r"(?<![A-Za-z])(" + _FT + r"(?:\s+(?:[A-Z]\.\s+)?" + _FT + r"){1,2})(?![A-Za-z])")
_FOREIGN_STOP = {s.lower() for s in (
    "New York", "Los Angeles", "San Francisco", "Hong Kong", "United States", "Silicon Valley",
    "Las Vegas", "San Diego", "San Jose", "Cape Town", "Abu Dhabi", "Saudi Arabia", "South Africa",
    "South Korea", "North America", "United Kingdom", "Middle East", "Sri Lanka", "New Zealand",
    "Buenos Aires", "Rio de Janeiro", "Tel Aviv", "Ho Chi Minh", "Kuala Lumpur", "Phnom Penh",
    "Hello World", "Good Morning", "Thank You",
)}

# --- addresses -------------------------------------------------------------
_CJK = "\u4e00-\u9fa5"
# chars that typically precede an address in running text; an address may start right after them
_STOP_START = "的地得了着过在住于是到从去把被给对请叫位于为"
_LEAD_STOP = set("的地得了着过在住于是到从去把被给对请叫位于为")
_BOUNDARY_AFTER = set("省市区县镇乡村路街巷弄号栋幢室层")
_NOSTART = "(?![" + _STOP_START + "])"
# one CJK char that is not a stop/particle char (place names do not contain them)
_CH = r"(?:(?![" + _STOP_START + r"])[\u4e00-\u9fa5])"
_PROV = _CH + "{2,4}(?:省|自治区)"
_CITY = _CH + "{2,4}市"
_DIST = _CH + "{2,3}(?:新区|区|县|旗)"
_STREET = _CH + "{2,4}(?:街道|镇|乡)"
_VILLAGE = _CH + "{2,4}(?:村|社区)"
_ROAD = _CH + "{1,6}(?:大道|大街|路|街|巷|弄|胡同)"
_NUM = r"\d+(?:-\d+)?(?:号院|号|弄|巷)"
_DETAIL = r"(?:[A-Za-z0-9]*[" + _CJK + r"]{0,5}(?:\d+|[A-Za-z])(?:号楼|栋|幢|单元|层|室|房|户))"
_GROUP = r"\d+组"
_SEG = _CH + "{1,2}(?:段|期)"
_HEAD = "(?:" + _DIST + "|" + _STREET + "|" + _VILLAGE + "|" + _ROAD + ")"
_TAIL = "(?:" + "|".join([_STREET, _VILLAGE, _ROAD, _SEG, _GROUP, _DETAIL]) + ")*" + "(?:" + _NUM + ")?" + _DETAIL + "*"
ADDR_RE = re.compile(_NOSTART + "(?:" + _PROV + ")?(?:" + _CITY + ")?(?:" + _HEAD + ")" + _TAIL)
_ADDR_STOP = {
    "工业园区", "开发区", "高新区", "保税区", "风景区", "生活区", "商业区", "住宅区", "工业区",
    "办公区", "教学区", "文化区", "旅游区", "示范区", "实验区", "自贸区", "高速路", "柏油路",
    "水泥路", "沥青路", "盘山路", "上坡路", "下坡路", "乡村路", "大城市", "小城市", "新城市",
    "老城市", "鱼米之乡", "老小区", "新小区", "大社区", "老旧社区",
}
_ROAD_STOP_END = ("公路", "铁路", "马路", "走路", "道路", "门路", "思路", "套路", "弯路", "死路", "出路", "后路", "退路", "生路", "短路", "电路", "水路", "陆路", "上路", "下路", "土路", "山路", "岔路", "大街", "上街", "逛街", "沿街", "临街", "当街", "世界", "边界", "交界", "大街小巷")


def _find_addresses(text):
    hits, pos, n = [], 0, len(text)
    while pos < n:
        prev_ok = pos == 0 or not ("\u4e00" <= text[pos - 1] <= "\u9fa5") or text[pos - 1] in _STOP_START or text[pos - 1] in _BOUNDARY_AFTER
        if not prev_ok or text[pos] in _LEAD_STOP:
            pos += 1
            continue
        m = ADDR_RE.match(text, pos)
        val = m.group(0) if m else ""
        while val and val[-1] in "的，。、；：:,. ":
            val = val[:-1]
        bad_road = m and m.group(0).startswith(val) and val.endswith(_ROAD_STOP_END) and not any(
            k in val for k in ("省", "市", "区", "县", "镇", "村"))
        nxt = text[pos + len(val)] if pos + len(val) < n else ""
        if val and nxt in "线途况费" and val[-1] in "路街巷道":
            bad_road = True
        if len(val) >= 3 and val not in _ADDR_STOP and not bad_road:
            hits.append({"type": "address", "value": val, "start": pos, "end": pos + len(val)})
            pos += len(val)
        else:
            pos += 1
    return hits


def _find_phones(text):
    out = []
    for m in PHONE_RE.finditer(text):
        out.append({"type": "phone", "value": m.group(1) + m.group(2) + m.group(3), "start": m.start(), "end": m.end()})
    return out


def _find_idcards(text):
    out = []
    for m in IDCARD_RE.finditer(text):
        raw = m.group(1)
        if id_checksum_ok(raw):
            out.append({"type": "idcard", "value": raw.upper(), "start": m.start(), "end": m.end()})
    return out


def _find_names(text):
    out = []
    for m in NAME_CUE_RE.finditer(text):
        out.append({"type": "name", "value": m.group(1), "start": m.start(1), "end": m.end(1)})
    for m in NAME_TITLE_RE.finditer(text):
        out.append({"type": "name", "value": m.group(0), "start": m.start(), "end": m.end()})
    for m in LAOXIAO_RE.finditer(text):
        if _laoxiao_ok(text, m.start(), m.end()):
            out.append({"type": "name", "value": m.group(0), "start": m.start(), "end": m.end()})
    for m in NAME3_RE.finditer(text):
        out.append({"type": "name", "value": m.group(0), "start": m.start(), "end": m.end()})
    for m in NAME2_RE.finditer(text):
        s0, e0 = m.start(), m.end()
        prev_ok = s0 == 0 or not ("\u4e00" <= text[s0 - 1] <= "\u9fa5") or text[s0 - 1] in _NAME2_PREV_OK
        next_ok = e0 == len(text) or not ("\u4e00" <= text[e0] <= "\u9fa5") or text[e0] in _NAME2_NEXT_OK
        if prev_ok and next_ok and m.group(0) not in _NAME_WORD_BLACKLIST:
            out.append({"type": "name", "value": m.group(0), "start": s0, "end": e0})
    for m in FOREIGN_RE.finditer(text):
        val = m.group(1)
        if val.lower() not in _FOREIGN_STOP:
            out.append({"type": "name", "value": val, "start": m.start(1), "end": m.end(1)})
    return out


_PRIORITY = {"idcard": 0, "phone": 1, "address": 2, "name": 3}


def detect(text):
    """Return non-overlapping PII entities sorted by start offset."""
    hits = _find_idcards(text) + _find_phones(text) + _find_addresses(text) + _find_names(text)
    hits.sort(key=lambda h: (h["start"], _PRIORITY[h["type"]], -(h["end"] - h["start"])))
    kept, last_end = [], -1
    for h in hits:
        if h["start"] >= last_end:
            kept.append(h)
            last_end = h["end"]
    return kept


def mask(value, type_):
    """Mask a single value: phone 138****8000, name 王**, idcard 110105********002X."""
    v = (value or "").strip()
    if type_ == "phone":
        d = re.sub(r"\D", "", v)
        if len(d) == 13 and d.startswith("86"):
            d = d[2:]
        return d[:3] + "****" + d[-4:] if len(d) >= 7 else "****"
    if type_ == "idcard":
        u = v.upper()
        return u[:6] + "********" + u[-4:] if len(u) == 18 else "****"
    if type_ == "name":
        if re.search(r"[A-Za-z]", v):
            parts = [p for p in re.split(r"\s+", v) if p]
            return " ".join(p[0] + "***" for p in parts)
        return v[0] + "**" if v else "****"
    if type_ == "address":
        return v[:2] + "****" if len(v) > 2 else "****"
    return "****"


def tokenize(text):
    """Replace every detected PII span with a vault placeholder; return masked text + entities."""
    hits = detect(text)
    out = text
    entities = []
    for h in sorted(hits, key=lambda x: x["start"], reverse=True):
        tok = vault.tokenize(h["type"], h["value"])
        out = out[:h["start"]] + tok + out[h["end"]:]
        entities.append({"type": h["type"], "value": h["value"], "token": tok,
                         "masked": mask(h["value"], h["type"])})
    entities.reverse()
    return {"text": out, "entities": entities}
