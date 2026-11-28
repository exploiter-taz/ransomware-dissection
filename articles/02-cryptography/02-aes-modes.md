## ال Modes of Operation: ازاي بتشفر ملف كامل

ال AES بيشتغل على block واحد: 16 bytes بس الملف اللي عايز تشفره ممكن يكون megabytes محتاج طريقة تقسم ال data ل blocks وتشفر كل واحد

الطريقة دي اسمها mode of operation وال mode اللي بتختاره بيفرق فرق كبير في ال security

## ECB: الطريقة الغلط

ECB اختصار Electronic Codebook 
ابسط mode ممكن: كل block بيتشفر لوحده بنفس المفتاح

```
Block 1 + Key → Ciphertext 1
Block 2 + Key → Ciphertext 2
Block 3 + Key → Ciphertext 3
```

المشكلة واضحة: لو block 1 و block 3 نفس ال plaintext، ال ciphertext بتاعهم هيكون نفسه بالظبط. ال patterns في ال plaintext بتظهر في ال ciphertext

في مثال مشهور: لو اخدت صورة بال bitmap format وشفرتها ب AES-ECB، الصورة المشفرة لسه فيها شكل الصورة الاصلية باين. ال colors اتغيرت بس ال shapes لسه موجودة. لان كل block فيه نفس اللون بيطلع نفس ال ciphertext

ده مش theoretical attack
ده ببساطة ان ال mode مش بيخبي ال patterns. اي حد بيبص على ال ciphertext يقدر يعرف اي ال blocks المتشابهة

ال ECB كمان deterministic: نفس ال plaintext + نفس ال key = نفس ال ciphertext دايما. ده بيخلي ال attacker يعمل dictionary: يشفر كل ال plaintexts المحتملة ويقارن

محدش المفروض يستخدم ECB لتشفير data اكبر من block واحد. بس بعض ال ransomware القديم استخدمه، وده كان نقطة ضعف اتاحت recovery في بعض الحالات

## CBC: ال Chain

ال CBC اختصار Cipher Block Chaining. الفكرة: قبل ما تشفر كل block، بتعمله XOR مع ال ciphertext بتاع ال block اللي قبله

```
Ciphertext[0] = AES(Plaintext[0] XOR IV)
Ciphertext[1] = AES(Plaintext[1] XOR Ciphertext[0])
Ciphertext[2] = AES(Plaintext[2] XOR Ciphertext[1])
```

كل block بيعتمد على اللي قبله. لو block 1 و block 3 نفس ال plaintext، ال ciphertext بتاعهم هيكون مختلف عشان اتعملهم XOR مع حاجات مختلفة

ال IV ده ال Initialization Vector: 16 bytes عشوائية بتستخدم لل block الاول (عشان مفيش ciphertext قبله). ال IV مش سري، بيتبعت مع ال ciphertext عادي. بس لازم يكون عشوائي وميتكررش

ليه ال IV مهم؟ من غيره، لو شفرت نفس الملف مرتين بنفس المفتاح، ال ciphertext هيكون نفسه. مع IV عشوائي كل مرة، نفس ال plaintext بيطلع ciphertext مختلف

### مشاكل CBC

ال CBC بيشفر block by block بالترتيب. مقدرش اشفر block 3 قبل ما block 2 يخلص، عشان محتاج ال ciphertext بتاعه. ده معناه ان ال encryption مش parallelizable. على processor فيه 8 cores، core واحد بس بيشتغل

ال decryption بقى ممكن يتعمل parallel عشان كل block محتاج بس ال ciphertext بتاع اللي قبله، وكل ال ciphertext blocks معروفة من الاول

مشكلة تانية: ال padding. ال AES محتاج ال block يكون 16 bytes بالظبط. لو اخر block في الملف 10 bytes بس، محتاج تضيف 6 bytes padding. PKCS#7 padding بيضيف bytes كلها قيمتها = عدد ال bytes المضافة. يعني لو ناقص 6 bytes بيضيف `06 06 06 06 06 06`

ال padding ده ممكن يكون attack surface. ال padding oracle attack بيستغل ان ال server بيقولك لو ال padding صح ولا غلط. من المعلومة دي بس (صح/غلط) تقدر تفك ال ciphertext كله byte byte من غير ما تعرف المفتاح

رغم المشاكل دي، CBC هو اكتر mode ال ransomware بيستخدمه. ال AES-256-CBC بتلاقيه في WannaCry وفي Ryuk وفي كتير غيرهم

## CTR: ال Stream

CTR اختصار Counter mode. فكرة مختلفة تماما: مش بتشفر ال plaintext نفسه. بتشفر counter وبتعمل XOR للنتيجة مع ال plaintext

```
Keystream[0] = AES(Nonce || Counter=0)
Keystream[1] = AES(Nonce || Counter=1)
Keystream[2] = AES(Nonce || Counter=2)

Ciphertext[0] = Plaintext[0] XOR Keystream[0]
Ciphertext[1] = Plaintext[1] XOR Keystream[1]
Ciphertext[2] = Plaintext[2] XOR Keystream[2]
```

ال Nonce (Number used ONCE) زي ال IV: قيمة عشوائية بتتبعت مع ال ciphertext. ال Counter بيبدا من 0 وبيزيد مع كل block

الميزة الكبيرة: كل block مستقل. ال keystream بتاع block 5 بيعتمد بس على ال nonce وال counter value اللي هو 5. مش محتاج ال blocks اللي قبله. ده معناه:

ال encryption و ال decryption الاتنين parallelizable. ال 8 cores يقدروا يشتغلوا في نفس الوقت. ده فرق كبير في السرعة

كمان مفيش padding. لو اخر block 10 bytes بس، بتاخد اول 10 bytes من ال keystream وبتعمل XOR. مفيش bytes زيادة ومفيش padding oracle attack

بس ال CTR عنده خطر كبير: لو استخدمت نفس ال nonce مع نفس ال key مرتين، ال keystream هيكون نفسه. ولو عملت XOR لاتنين ciphertexts بنفس ال keystream:

```
C1 XOR C2 = (P1 XOR K) XOR (P2 XOR K) = P1 XOR P2
```

ال key اختفى. بقى عندك XOR بين ال plaintexts وده سهل جدا تفكه. ال nonce reuse بيكسر CTR تماما

## GCM: ال Authentication

GCM اختصار Galois/Counter Mode. هو CTR + authentication. بيشفر بنفس طريقة CTR بس كمان بيحسب authentication tag (عادة 16 bytes) بيثبت ان ال ciphertext محدش عدله

ليه ده مهم؟ ال AES في CBC و CTR بيدوك confidentiality بس: محدش يقدر يقرا ال data. بس مفيش حاجة بتمنع حد يغير ال ciphertext. في CBC لو غيرت byte في ال ciphertext ال decryption هيطلع data غلط بس مفيش error. ال program اللي بيفك التشفير مش هيعرف ان حد عبث بال data

GCM بيحل ده. لو اي byte في ال ciphertext اتغير، ال authentication tag مش هيتطابق وال decryption يرفض

بعض ال ransomware الحديث بيستخدم GCM. بس في الواقع ال authentication مش مهم للattacker قد ما هو مهم لل performance: GCM بيستفيد من hardware acceleration كويس (ال processors الحديثة فيها CLMUL instruction لل Galois field multiplication)

## ايه اللي ال Ransomware بيختار

ال ransomware developers بيختاروا ال mode على اساسين: السرعة والبساطة

**CBC** هو الاكتر استخدام عشان:
- كل ال crypto libraries بتدعمه
- مفيش خطر nonce reuse زي CTR (ال IV لو اتكرر ال ضرر اقل)
- الكود بتاعه بسيط

**CTR** بيظهر في ال ransomware اللي بيهتم بالسرعة عشان ال parallel encryption. لما بتشفر terabytes من الملفات على server، الفرق في السرعة بيفرق

**GCM** بيظهر في ال ransomware الحديث بس مش عشان ال authentication. عشان CTR + hardware acceleration

**ECB** بتلاقيه بس في ال ransomware الرديء. وده بالظبط اللي بيخلي ال incident responder يقدر يرجع data

## ال IV في ال Ransomware

ال IV/Nonce اللي ال ransomware بيولده لكل ملف هو حاجة حساسة. لو ال ransomware بيستخدم CBC:

IV جديد وعشوائي لكل ملف = كويس (من منظور ال attacker)
نفس ال IV لكل الملفات = غلطة. لان كده اول block في كل ملف اتشفر نفس ال plaintext هيطلع نفس ال ciphertext. ممكن تستنتج معلومات من ده

ال IV غالبا بيتخزن في اول 16 bytes من الملف المشفر، او في footer في الاخر. في ال incident response لما بتعمل analysis لملف مشفر، اول حاجة بتبص عليها: فين ال IV وفين ال encrypted data بتبدا

## ال Padding في ال Incident Response

لو ال ransomware بيستخدم CBC مع PKCS#7 padding، اخر block في كل ملف فيه padding bytes. ده بيديك معلومة: تقدر تعرف حجم الملف الاصلي بالظبط

```
حجم الملف المشفر: 1,048,592 bytes
اول 16 bytes: IV
الباقي: 1,048,576 bytes = 65,536 blocks

لو بعد ال decryption اخر byte في اخر block هو 0x03
يبقى ال padding هو 03 03 03 (3 bytes)
الحجم الاصلي = 1,048,576 - 3 = 1,048,573 bytes
```

بعض ال ransomware بيخزن الحجم الاصلي في ال file footer عشان ال decryptor بتاعه يعرف يشيل ال padding. ده معلومة اضافية بتفيد في ال analysis

## الربط

دلوقتي فهمنا AES من جوا (المقال الاول) وعرفنا ازاي بنشفر data اكبر من 16 bytes (المقال ده)

بس لسه عندنا مشكلة ال key management اللي المقال الاول خلص بيها: ازاي المفتاح يكون سري ويكون recoverable في نفس الوقت

المقال الجاي بيدخل في ChaCha20: cipher تاني غير AES. بعض ال ransomware الحديث بيفضله عشان اسباب هنشرحها هناك. وبعدها ندخل في RSA وال asymmetric encryption اللي بيحل مشكلة المفتاح




