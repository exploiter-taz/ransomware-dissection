## ال Symmetric Encryption ومشكلة المفتاح

ال ransomware من غير encryption هو مجرد برنامج بيخرب ملفات
اللي بيخلي ransomware شغال ك business model هو ان الملفات بتترجع لما الضحية يدفع
ده معناه ان ال encryption لازم يكون صح: قوي كفاية ان محدش يفكه من غير المفتاح، ومتصمم بطريقة ان المفتاح يوصل للضحية بعد الدفع

ال module ده بيشرح ال cryptography من جوا
هنفهم ازاي AES بيشتغل على مستوى ال bytes، ايه الفرق بين ال modes، ليه RSA بطيء، ازاي ال hybrid scheme بيحل المشكلة، وايه الاخطاء اللي ال ransomware developers بيعملوها واللي بتخلي ال decryption ممكن من غير دفع

نبدا بالسؤال الاساسي: لو عندك ملف عايز تشفره، ايه ابسط طريقة؟

## ال Symmetric Encryption

ال symmetric معناها ان نفس المفتاح اللي بيشفر هو اللي بيفك التشفير

```
plaintext + key → ciphertext
ciphertext + key → plaintext
```

نفس المفتاح في الاتجاهين. زي قفل بمفتاح واحد: اللي يقفله هو اللي يفتحه

ابسط مثال هو XOR
لو عندك byte واحد من ال data و byte واحد مفتاح:

```
data:   0x41  (حرف A)
key:    0x7F
XOR:    0x3E  (ciphertext)

0x3E XOR 0x7F = 0x41  (رجعنا ل A)
```

ال XOR بيشفر وبيفك بنفس العملية بس XOR لوحده ضعيف جدا لو المفتاح اقصر من ال data بيتكرر، ومن ال pattern بتاع التكرار ده تقدر تستخرج طول المفتاح (Kasiski examination) وبعدها تكسره byte byte

ال AES حاجة مختلفة تماما

## ليه AES

ال AES اختصار Advanced Encryption Standard قبله كان في DES ال Data Encryption Standard من السبعينات 
بس DES المفتاح بتاعه 56 bit وده بقى صغير في 1999 ال EFF بنت machine اسمها Deep Crack كسرت DES في 22 ساعة

ف NIST فتحت مسابقة لاختيار standard جديدو ال 15 algorithm اتقدموا في 2001 اختاروا Rijndael (اسم مخترعيه البلجيكيين Joan Daemen و Vincent Rijmen) بقى AES

ال AES بيشتغل على blocks كل block حجمه 128 bit (16 bytes). المفتاح ممكن يكون 128 او 192 او 256 bit. ال ransomware غالبا بيستخدم AES-256 عشان محدش يقدر يقول ان ال encryption ضعيف

ال 128 bit block ده بيتحط في matrix اسمها ال State:

```
ال 16 bytes بتتحط column by column:

byte[0]  byte[4]  byte[8]   byte[12]
byte[1]  byte[5]  byte[9]   byte[13]
byte[2]  byte[6]  byte[10]  byte[14]
byte[3]  byte[7]  byte[11]  byte[15]
```

و ال 4×4 matrix كل خانة فيها byte واحد
كل عمليات AES بتشتغل على ال matrix دي

## ال Rounds

ال AES بيشفر ال block على مراحل اسمها rounds. عدد ال rounds على حسب طول المفتاح:

```
AES-128:  10 rounds
AES-192:  12 rounds
AES-256:  14 rounds
```

كل round فيها 4 عمليات بالترتيب:

1. **SubBytes**:
  بيبدل كل byte بقيمة تانية من جدول ثابت اسمه ال S-Box
2. **ShiftRows**: 
 بيلف ال rows في ال matrix
3. **MixColumns**: 
 بيخلط ال bytes جوا كل column
4. **AddRoundKey**:
 بيعمل XOR لل state مع جزء من المفتاح

ال round الاخيرة مفيهاش MixColumns. وقبل اول round في AddRoundKey لوحدها (initial round key addition)

ده معناه ان AES-256 بيمرر كل block من 14 round، كل واحدة فيها 4 عمليات
ال plaintext بيتبدل ويتلف ويتخلط ويتعمله XOR مع المفتاح 14 مرة
النتيجة ان تغيير bit واحد في ال plaintext بيغير نص ال ciphertext تقريبا (ده اسمه ال avalanche effect)

## SubBytes

ال SubBytes هي ال non-linear operation في AES
كل byte في ال state بيتبدل بقيمة تانية من جدول ثابت حجمه 256 byte

ال S-Box مش ارقام عشوائية كل قيمة محسوبة رياضيا: ال byte بيتعامل معاه ك element في Galois Field GF(2^8)، بياخد ال multiplicative inverse بتاعه، وبعدين بيعمله affine transformation

عمليا: بتاخد ال byte، ال nibble العلوي (ال 4 bits الاولى) هو رقم ال row في الجدول، وال nibble السفلي هو رقم ال column

```
S-Box (اول كام row):
     0    1    2    3    4    5    6    7    8    9    a    b    c    d    e    f
0  [63]  7c   77   7b   f2   6b   6f   c5   30   01   67   2b   fe   d7   ab   76
1   ca   82   c9   7d   fa   59   47   f0   ad   d4   a2   af   9c   a4   72   c0
2   b7   fd   93   26   36   3f   f7   cc   34   a5   e5   f1   71   d8   31   15
...
```

يعني byte `0x00` بيتبدل ب `0x63`
و byte `0x01` بيتبدل بـ `0x7c` وهكذا

ليه ده مهم؟ لان من غير ال non-linearity دي، كل ال operations التانية (ShiftRows, MixColumns, AddRoundKey) هتبقى linear ممكن تتحل ب system of linear equations
ال S-Box هو اللي بيكسر ال linearity ويخلي ال cipher مقاوم لل linear و differential cryptanalysis

## ShiftRows

بعد SubBytes، كل row في ال state matrix بيتلف شمال بعدد معين:

```
Row 0: مبيتحركش
Row 1: بيتلف 1 شمال
Row 2: بيتلف 2 شمال
Row 3: بيتلف 3 شمال
```

مثال:

```
Before:              After:
s0  s4  s8   s12     s0  s4  s8   s12
s1  s5  s9   s13     s5  s9  s13  s1
s2  s6  s10  s14     s10 s14 s2   s6
s3  s7  s11  s15     s15 s3  s7   s11
```

ال shift بيوزع ال bytes على columns مختلفة. من غيره، كل column هيتشفر مستقل عن التاني (لان MixColumns بتشتغل على column واحد)
ال ShiftRows بيخلي bytes من columns مختلفة يتخلطوا مع بعض في MixColumns اللي بعدها

## MixColumns

كل column في ال state (4 bytes) بيتضرب في matrix ثابتة في GF(2^8):

```
[2  3  1  1]   [s0]     [s0']
[1  2  3  1] × [s1]  =  [s1']
[1  1  2  3]   [s2]     [s2']
[3  1  1  2]   [s3]     [s3']
```

الضرب هنا مش ضرب ارقام عادي ده ضرب في Galois Field
ضرب في 2 معناه shift left واحد و XOR مع `0x1B` لو ال high bit كان 1
ضرب في 3 معناه ضرب في 2 XOR مع القيمة الاصلية

ال MixColumns بتخلي كل byte في ال column يعتمد على كل ال bytes التانية في نفس ال column. ده بيدي diffusion: تغيير byte واحد في ال input بيأثر على 4 bytes في ال output بعد round واحدة

وال ShiftRows + MixColumns مع بعض بيعملوا full diffusion: بعد roundين، كل byte في ال output بيعتمد على كل ال 16 bytes في ال input

## AddRoundKey

ابسط عملية: XOR بين ال state وال round key

ال round key بييجي من ال Key Schedule
ال AES بياخد ال master key (256 bit مثلا) وبيولد منه round key لكل round العملية اسمها Key Expansion وبتستخدم ال S-Box و constants اسمها Rcon

كل round بتحتاج 128 bit `حجم ال state` ل AES-256 عندنا 14 round + initial، يعني 15 × 128 = 1920 bit من المفاتيح
كلهم بيتولدوا من ال 256 bit الاصليين

ال AddRoundKey هي العملية الوحيدة اللي فيها المفتاح. من غيرها، ال encryption هيكون نفسه لكل الناس. ال key هو اللي بيخلي ال ciphertext بتاعك مختلف عن ciphertext حد تاني شفر نفس ال data

## ال Decryption

ال AES decryption هو ال encryption بالعكس. كل round بتعمل:

```
Inverse AddRoundKey   نفس ال XOR، عشان XOR inverse of itself
Inverse MixColumns    ضرب في ال inverse matrix
Inverse ShiftRows     لف يمين بدل شمال
Inverse SubBytes      جدول عكسي، ال inverse S-Box
```

نفس المفتاح. نفس ال round keys بس بالعكس (من الاخر للاول). ده symmetric encryption: encrypt و decrypt بنفس المفتاح

## ال AES في الواقع

ال processors الحديثة فيها hardware instructions لل AES. Intel سمتها AES-NI (AES New Instructions). بدل ما ال CPU يعمل كل ال SubBytes و ShiftRows و MixColumns في software، في instruction واحدة اسمها `AESENC` بتعمل round كاملة في cycle واحد

```
AESENC xmm1, xmm2     // round واحدة
AESENCLAST xmm1, xmm2 // ال round الاخيرة (من غير MixColumns)
AESDEC xmm1, xmm2     // inverse round
AESDECLAST xmm1, xmm2 // inverse الاخيرة
```

ده بيخلي AES سريع جدا. على processor حديث، AES-256 بيشفر بسرعة اكتر من gigabyte في الثانية
ال ransomware بيستفيد من ده: تشفير كل ملفات الضحية بيتم في دقائق مش ساعات

## المشكلة

كل اللي فوق ده حلو 
ال AES قوي وسريع ومفيش حد كسره. بس في مشكلة واحدة بتخرب كل حاجة:

ازاي ال ransomware هيوصل المفتاح للضحية بعد الدفع؟

فكر في ال scenario ده:

1. ال ransomware بيشتغل على جهاز الضحية
2. بيولد AES key
3. بيشفر كل الملفات
4. ... وبعدين؟

لو ال key محفوظ على جهاز الضحية، ال incident responder هيلاقيه ويفك التشفير من غير دفع. لو ال key مش محفوظ في اي مكان، محدش يقدر يفك التشفير حتى لو الضحية دفع

لو ال ransomware بيبعت ال key لل C2 server، طيب لو ال network مكنش شغال؟ او لو ال firewall بيمنع ال connection؟ ال key ضاع والملفات راحت للابد حتى لو الضحية دفعت. ولما ده يحصل كذا مرة، الناس هتعرف ان الدفع مش مضمون ومحدش هيدفع تاني
ال ransomware group يخسر فلوسه

## الحل الحقيقي: Asymmetric Encryption

ال symmetric encryption لوحده مش كافي لل key management في ال ransomware
المشكلة مش في قوة ال AES المشكلة في ال key: لازم يكون سري (عشان محدش يفكه) ولازم يكون recoverable عشان الضحية يرجع ملفاته بعد الدفع

الحل هو ال asymmetric encryption: نوع تاني من ال cryptography فيه مفتاحين مختلفين واحد بيشفر والتاني بيفك. ده بالظبط اللي هنشرحه في المقال الجاي

بس قبل ما نوصل هناك، في مشكلة تانية في AES لسه مشرحناهاش: ال block ده 16 bytes بس، والملف ممكن يكون megabytes
ازاي بتشفر ملف كامل ب algorithm بيشتغل على 16 bytes بس؟ ده موضوع ال modes of operation في المقال اللي بعده