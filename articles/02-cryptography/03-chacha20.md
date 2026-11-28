## ChaCha20: ال cipher اللي بيشتغل من غير hardware

المقالين اللي فاتوا كانوا عن AES: ازاي بيشتغل من جوا وازاي ال modes بتاعته بتشفر ملفات كاملة

بس AES مش ال cipher الوحيد اللي ال ransomware بيستخدمه. في cipher تاني اسمه ChaCha20 بدأ يظهر في ال ransomware الحديث بشكل ملحوظ. Conti و BlackBasta و Hive و REvil كلهم استخدموه

ال سؤال: ليه ransomware يسيب AES وهو standard ومدعوم بال hardware ويروح لحاجة تانية؟

## المشكلة اللي ChaCha20 بيحلها

ال AES سريع جدا على ال processors الحديثة عشان AES-NI. بس مش كل ال targets عندها AES-NI

servers قديمة، اجهزة embedded، بعض ال ARM processors. على ال machines دي AES بيشتغل في software وبيكون ابطأ بكتير

ChaCha20 مختلف: هو مصمم من الاول انه يكون سريع في software. مش محتاج hardware instructions. على processor من غير AES-NI، ال ChaCha20 بيكون اسرع من AES بمرتين او تلاتة

وحتى على processor فيه AES-NI، ال ChaCha20 لسه سريع كفاية. مش اسرع من AES-NI بس مش ابطأ بفرق يفرق

ال ransomware developers بيفضلوه عشان سبب عملي: كود واحد بيشتغل بنفس السرعة على اي machine. مش محتاج يعمل check لل AES-NI ويغير ال code path

## ال Design

ChaCha20 من تصميم Daniel Bernstein (نفس الشخص اللي صمم Curve25519 وال NaCl crypto library)

هو stream cipher مش block cipher. الفرق:
- Block cipher (زي AES): بياخد block ثابت (16 bytes) وبيشفره
- Stream cipher: بيولد stream من ال bytes العشوائية (keystream) وبيعملها XOR مع ال plaintext

ال ChaCha20 بيبني ال keystream من 3 حاجات:
- Key: 256 bit (32 bytes)
- Nonce: 96 bit (12 bytes)
- Counter: 32 bit (4 bytes)، بيبدا من 0 وبيزيد مع كل block

ال block هنا حجمه 64 bytes (مش 16 زي AES)

## ال State Matrix

ال ChaCha20 بيشتغل على state حجمها 512 bit متقسمة 16 word كل واحد 32 bit مرتبين في 4×4 matrix:

```
cccccccc  cccccccc  cccccccc  cccccccc
kkkkkkkk  kkkkkkkk  kkkkkkkk  kkkkkkkk
kkkkkkkk  kkkkkkkk  kkkkkkkk  kkkkkkkk
bbbbbbbb  nnnnnnnn  nnnnnnnn  nnnnnnnn

c = constant    k = key    b = block counter    n = nonce
```

ال 4 words الاولانية ثابتة دايما: `0x61707865  0x3320646e  0x79622d32  0x6b206574` ودي ال ASCII بتاع "expand 32-byte k". اي حد بيعمل implementation لازم يستخدم نفس القيم دي

ال 8 words اللي بعدهم هم ال key (256 bit)
ال word اللي بعدهم هو ال block counter
واخر 3 words هم ال nonce

## ال Quarter Round

العملية الاساسية في ChaCha20 اسمها quarter round. بتاخد 4 words (a, b, c, d) وبتعملهم mixing:

```
a += b;  d ^= a;  d <<<= 16;
c += d;  b ^= c;  b <<<= 12;
a += b;  d ^= a;  d <<<= 8;
c += d;  b ^= c;  b <<<= 7;
```

`<<<=` معناها rotate left

كل سطر فيه 3 عمليات بس: addition و XOR و rotation. كلهم عمليات ال CPU بيعملها في cycle واحدة. مفيش lookup tables (زي ال S-Box في AES) ومفيش multiplication في Galois Field

ده بالظبط ال design decision اللي بيخلي ChaCha20 سريع في software: بيستخدم بس العمليات اللي كل processor في الدنيا بيعملها بنفس السرعة

## ال Rounds

ال ChaCha20 بيعمل 20 round (عشان كده اسمه ChaCha**20**)

كل round فيها 4 quarter rounds. بس مش كلهم على نفس ال positions:

ال rounds الفردية (1, 3, 5, ...) بتشتغل على ال columns:
```
QR(0, 4,  8, 12)
QR(1, 5,  9, 13)
QR(2, 6, 10, 14)
QR(3, 7, 11, 15)
```

ال rounds الزوجية (2, 4, 6, ...) بتشتغل على ال diagonals:
```
QR(0, 5, 10, 15)
QR(1, 6, 11, 12)
QR(2, 7,  8, 13)
QR(3, 4,  9, 14)
```

column round بتخلط ال words جوا كل column. diagonal round بتخلط words من columns مختلفة. الاتنين مع بعض بيعملوا full diffusion: بعد كذا round كل bit في ال output بيعتمد على كل bit في ال input

بعد ال 20 round، ال state الاصلية (قبل ال rounds) بتتجمع مع ال state النهائية (بعد ال rounds) word by word. ده ال feedforward step وده بيمنع ان حد يرجع من ال output لل state

ال 64 bytes الناتجين هم ال keystream لل block ده

## ال Encryption

عملية ال encryption نفسها بسيطة:

```
keystream = ChaCha20_Block(key, counter, nonce)
ciphertext = plaintext XOR keystream
```

لو الملف اكبر من 64 bytes: بتزود ال counter وبتولد block تاني من ال keystream. وهكذا

ال counter 32 bit يعني بيوصل لحد 2^32 blocks × 64 bytes = 256 GB قبل ما يلف. ده كافي لاي ملف عملي

ال decryption نفس ال encryption بالظبط: بتولد نفس ال keystream وبتعمل XOR تاني. `(plaintext XOR keystream) XOR keystream = plaintext`

## Poly1305: ال Authentication

في الغالب ChaCha20 مبيتستخدمش لوحده. بيتستخدم مع Poly1305 ك AEAD (Authenticated Encryption with Associated Data). الاتنين مع بعض اسمهم ChaCha20-Poly1305

Poly1305 هو MAC (Message Authentication Code) بيولد tag حجمه 128 bit (16 bytes) بيثبت ان ال ciphertext محدش عدله

ال فكرة زي GCM في AES: بتشفر وبتعمل authentication في نفس الوقت. لو حد غير byte واحد في ال ciphertext ال tag مش هيتطابق

ChaCha20-Poly1305 بقى ال standard في TLS 1.3 وفي WireGuard وفي SSH. مش حاجة ال ransomware اخترعها، دي ال industry بتستخدمها

## ليه ال Ransomware بيفضل ChaCha20

الاسباب عملية مش نظرية:

**سرعة ثابتة على اي hardware**: ال ransomware مش عارف هيشتغل على ايه. ممكن desktop حديث فيه AES-NI وممكن server من 2012 مفيهوش. ChaCha20 بيدي performance مضمون على الاتنين

**كود ابسط**: ال implementation اقصر واصعب تغلط فيه. مفيش S-Box ومفيش Galois Field multiplication ومفيش key schedule معقد. ال quarter round هو 4 سطور بس

**ال nonce اكبر**: في ChaCha20 ال nonce 96 bit. في AES-CTR ال nonce عادة 64 bit (وال counter ياخد الباقي). nonce اكبر معناه احتمال اقل لل nonce collision لو بتولد nonces عشوائية لكل ملف

**مفيش timing attacks**: ال AES في software (من غير AES-NI) بيستخدم lookup tables. الوقت اللي ال CPU بياخده يقرأ من ال table بيعتمد على ال cache state، وده بيسرب معلومات عن ال key. ChaCha20 مفيهوش lookup tables اصلا، كل العمليات constant-time

ال سبب الاخير ده مش مهم لل ransomware (مين هيعمل timing attack على ransomware؟) بس بيوريك ليه ال crypto community بتفضل ChaCha20 في بعض ال use cases

## ChaCha20 مقابل AES في ال Incident Response

لو بتعمل analysis لملف مشفر بـ ChaCha20:

ال structure مختلف عن AES. مفيش padding (زي CTR mode). ال nonce عادة 12 bytes مش 16 (زي AES IV). ال block size 64 bytes مش 16

بعض ال ransomware بيخزن ال nonce في ال file footer مع ال encrypted key. بعضه بيخزنه في ال header. لازم تعرف ال format عشان تعرف تعمل parsing

لو ال ransomware غلط في ال nonce handling (استخدم نفس ال nonce لاكتر من ملف مع نفس ال key)، نفس ال attack بتاع CTR mode بيشتغل: `C1 XOR C2 = P1 XOR P2` وال key ضاع

بس ده بيحصل اقل مع ChaCha20 عشان ال nonce اكبر (96 bit مقابل 64). احتمال ال collision اقل بكتير

## الربط

عرفنا دلوقتي cipher تاني غير AES وفهمنا ليه ال ransomware الحديث بيفضله في بعض الحالات

بس سواء AES او ChaCha20 ال مشكلة واحدة: الاتنين symmetric. نفس المفتاح بيشفر وبيفك. لسه محتاجين نحل ازاي المفتاح يكون سري ومتاح في نفس الوقت

المقال الجاي: RSA وال asymmetric encryption. هناك هنشوف ازاي الاتنين مفاتيح (واحد عام وواحد خاص) بيحلوا ال key management problem اللي لسه مفتوحة من المقال الاول
