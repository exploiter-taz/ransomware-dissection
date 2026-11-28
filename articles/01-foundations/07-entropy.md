## Entropy: ازاي تعرف ان الملف مخبي حاجة

عندك ملف exe مشبوه فتحته في ال PE viewer ولقيت ال imports فاضية تقريبا (عرفنا في المقال اللي فات ليه) ال sections شكلها عادي: `.text` و `.data` و `.rsrc`. بس في section واحد حجمه كبير وانت مش فاهم ايه اللي جواه

ازاي تعرف لو ال section ده فيه كود عادي ولا فيه payload مشفر مستني يتفك وقت التشغيل؟

الاجابة في ال entropy

## ايه هو ال Entropy

ال entropy مقياس لل randomness في اي مجموعة bytes
الفكرة من information theory بتاعت Claude Shannon: كل ما ال bytes تكون عشوائية اكتر، ال entropy يكون اعلى

الحساب بسيط: بتاخد كل byte value ممكن (0 لحد 255) وبتحسب كام مرة ظهر في ال data
من ال frequency بتاع كل value بتحسب ال probability بتاعه، وبتحط في المعادلة:

```
H = -Σ p(x) × log₂(p(x))
```

ال `p(x)` هو عدد مرات ظهور ال byte مقسوم على اجمالي عدد ال bytes
ال log₂ بيحول الرقم ل bits
 الناتج بيكون من 0 لحد 8 (شامل الاتنين)
 
 ال 8 لان عندنا 256 byte value ممكن و `log₂(256) = 8`

## ايه معنى الارقام

**صفر** معناه ان كل ال bytes نفس القيمة.
 ملف كله `0x00` مثلا مفيش اي information

**8** معناه ان كل byte value من 0 لحد 255 ظاهر بنفس ال frequency بالظبط. ده يعني ال data عشوائية تماما
الارقام العشوائية الحقيقية (من `/dev/urandom` مثلا) بتدي 7.99

الحاجة المهمة: ال encryption الكويس بيخلي ال data تبان عشوائية
 ال AES-256-CBC لو شفرت بيه ملف، ال output هيكون entropy تقريبا 8.0 مش هتفرقه عن random noise
ده بالظبط اللي بيحصل لما ransomware يشفر ملفاتك

بين الصفر و 8 في range واسع. ال text العادي (ASCII) بيكون حوالي 4 لحد 5 لان الحروف بتتكرر بشكل معين (ال `e` في الانجليزي اكتر من ال `z`)

 ال compiled code بيكون حوالي 5.5 لحد 6.5 لان في patterns بتتكرر في ال instructions بس في تنوع كفاية

## ليه ال sections مش ال file كله

ممكن تحسب entropy لل file كله وتاخد رقم واحد بس ده مش مفيد

تخيل exe عادي فيه `text` section عادي (entropy 6.0) و `.rsrc` section فيه payload مشفر (entropy 7.9)

 لو حسبت entropy ال file كله هتاخد رقم في النص حوالي 7.0 ومش هتلاحظ حاجة غريبة

بس لو حسبت entropy كل section لوحده، هتلاقي:
```
.text    6.12   ← compiled code عادي
.data    4.85   ← initialized data
.rsrc    7.93   ← ده مشفر
```

ال `.rsrc` بان فورا المفروض ال resources (icons, strings, manifests) متكونش عشوائية كده
لما section ال entropy بتاعه فوق 7.0 ده red flag

## ال packed binary

ال packer زي UPX بياخد كل ال sections ويضغطهم في section واحد وبيحط stub صغير بيفك الضغط وقت التشغيل

PE عادي:
```
.text    6.20   (120 KB)
.data    3.50   (8 KB)
.rsrc    4.10   (32 KB)
```

نفس ال PE بعد UPX:
```
UPX0     0.00   (0 KB, empty, هيتملى وقت التشغيل)
UPX1     7.52   (64 KB, الكود المضغوط)
.rsrc    4.10   (32 KB, UPX بيسيب ال resources)
```

الحجم قل من 160 KB لـ 96 KB وال entropy بتاع ال code section طلع من 6.2 لـ 7.5. ده لان الضغط بيشيل ال redundancy. كل ما الضغط يكون احسن، ال output يكون اقرب لل random

في فرق مهم بين ال compression و ال encryption في ال entropy. الاتنين بيرفعوا ال entropy بس مش بنفس الدرجة. ال compressed data بيكون entropy بتاعه حوالي 7.2 لحد 7.8. ال encrypted data بيكون 7.9 لحد 8.0. الفرق صغير بس موجود: ال compression مش بيوصل لل perfect randomness عشان في structure في ال compressed format نفسه (headers, huffman tables, block markers)

## ال Ransomware والـ Entropy

ال ransomware بيستخدم ال entropy من جهتين:

**ال binary نفسه** غالبا packed او فيه encrypted payload. ال ransomware developers بيخبوا ال encryption logic وال ransom note templates جوا section مشفر. وقت التشغيل ال binary بيفك التشفير في ال memory ويشغل ال payload الحقيقي. لما بتبص على ال binary في ال static analysis بتلاقي section واحد ال entropy بتاعه قريب من 8 وده ال payload

**ملفات الضحية بعد التشفير** ال entropy بتاعها بيتغير. ملف Word عادي ال entropy بتاعه حوالي 4 لحد 5. بعد ما ال ransomware يشفره بيبقى 7.99. ده بيفيد في ال incident response: لو عايز تعرف اي الملفات اللي اتشفرت على ال disk، احسب ال entropy لكل ملف. اللي فوق 7.5 غالبا اتشفر

بس خد بالك: ملفات مضغوطة اصلا (`.zip`, `.jpg`, `.mp4`, `.docx` لان Office format compressed) ال entropy بتاعها عالي من الاول. `.jpg` عادي ممكن يكون 7.7 من غير ما يكون مشفر. عشان كده مش بتعتمد على entropy لوحده. بتبص على ال file header كمان: لو ال magic bytes بتاعت ال format مش موجودة (مفيش `PK` في اول `.docx` مثلا) وال entropy عالي، يبقى اتشفر

## الحساب بـ Python

```python
import math
from collections import Counter

def entropy(data):
    if not data:
        return 0.0

    counts = Counter(data)
    total = len(data)
    ent = 0.0

    for count in counts.values():
        p = count / total
        ent -= p * math.log2(p)

    return ent
```

`Counter` بيعد كل byte value كام مرة ظهر. بعدها بنلف على ال counts ونحسب المعادلة. النتيجة رقم بين 0 و 8

عشان نحسب entropy لكل PE section:

```python
import pefile

def section_entropy(filepath):
    pe = pefile.PE(filepath)

    print(f"{'Section':<12} {'Entropy':>8}  {'Size':>10}  {'Note'}")
    print("-" * 50)

    for section in pe.sections:
        name = section.Name.decode().rstrip('\x00')
        data = section.get_data()
        ent = entropy(data)
        size = len(data)

        note = ""
        if ent > 7.5:
            note = "HIGH - encrypted/packed"
        elif ent > 7.0:
            note = "suspicious"
        elif ent < 1.0:
            note = "empty/padding"

        print(f"{name:<12} {ent:>8.4f}  {size:>10,}  {note}")

section_entropy("suspicious.exe")
```

ال `pefile` library بتعمل parse لل PE headers وبتديك كل section لوحده. بعدها بنحسب entropy لكل واحد ونقارن. ال [`entropy_check.py`](../../codes/01-foundations/entropy_check.py) فيه ال script كامل بيحسب entropy لكل section ويقولك لو في حاجة مشبوهة:

```
python entropy_check.py suspicious.exe
```

## ادوات بتعمل ده

**pestudio**:
 من اول ما تفتح binary بيحسب entropy لكل section ويحط indicators لو لقى حاجة مشبوهة. لو section ال entropy بتاعه اعلى من 7.0 بيلونه احمر

**Detect It Easy (DIE)**:
 بيعرف ال packer المستخدم من ال signatures. لو ال binary packed ب UPX ولا Themida ولا VMProtect هيقولك. وبيعرض ال entropy كـ graph عشان تشوف ال distribution على ال file كله

**CyberChef**:
 لو عايز تحسب entropy لقطعة data عشوائية. ال Entropy operation بيديك الرقم وال histogram

**في ال terminal**:
```bash
python3 -c "
import math, sys, collections
data = open(sys.argv[1],'rb').read()
c = collections.Counter(data)
t = len(data)
print(f'{-sum(n/t*math.log2(n/t) for n in c.values()):.4f}')
" suspicious.exe
```

one-liner بيحسب entropy لاي ملف

## ايه اللي بتبص عليه فعلا

لما بتعمل static analysis ل PE مشبوه، ده ترتيب ال checks:

بتفتح في pestudio او DIE الاول
بتبص على ال entropy لكل section. لو كلهم تحت 7 يبقى مش packed وتقدر تكمل static analysis عادي
 تبص على ال imports (مقال 04)، تبص على ال strings، تبص على ال sections في ال disassembler

لو section واحد او اكتر ال entropy فوق 7.5، يبقى محتاج تعمل dynamic analysis تشغل في sandbox وتعمل dump لل memory بعد ما ال unpacking يخلص. ال payload الحقيقي بيبان في ال memory dump مش في ال file على ال disk

لو ال binary كله section واحدة ال entropy عالي واسم ال section مش معتاد (مش `.text` ولا `.code`)، ده غالبا custom packer. UPX بيسمي ال sections `UPX0`, `UPX1`. Themida بتسمي `.themida`. الباقي بيستخدموا اسامي عشوائية

ولو لقيت section ال entropy بتاعه 0 وحجمه كبير (زي `UPX0` في المثال اللي فوق)، ده section فاضي هيتملى وقت التشغيل. ال packer بيعمله allocate في ال PE بس مبيحطش فيه data. وقت التشغيل ال stub بيفك ال compressed data ويكتبها هناك

## الربط

ال entropy هو اخر حتة في ال puzzle:

- في مقال ال PE (03) اتعلمنا نقرأ ال sections وال headers
- في مقال ال API (04) شفنا ازاي ال imports بتتخبى
- في مقال ال assembly (05) اتعلمنا نقرأ ال disassembly
- في مقال ال PEB (06) فهمنا ازاي ال malware بيلاقي APIs من غير imports

دلوقتي مع ال entropy نقدر نبص على binary ونفهم حاجات كتير قبل ما نشغله: هل هو packed ولا لا، اي ال sections اللي فيها data مشفرة، وهل محتاج dynamic analysis ولا ال static analysis كفاية

ده بيخلص ال foundations...
