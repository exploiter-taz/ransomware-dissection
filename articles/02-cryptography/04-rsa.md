## RSA: المفتاحين اللي بيحلوا المشكلة

من اول المقال الاول واحنا بنقول ان ال symmetric encryption عنده مشكلة: نفس المفتاح بيشفر وبيفك. ال ransomware محتاج المفتاح يكون سري (عشان الضحية ميفكش الملفات لوحده) ومتاح (عشان يرجعهم بعد الدفع)

RSA بيحل ده بفكرة بسيطة: مفتاحين مختلفين. واحد بيشفر والتاني بيفك. اللي بيشفر مش قادر يفك

## ال Public و ال Private

ال RSA بيولد pair من المفاتيح:
- **Public key**: ممكن تديه لاي حد. بيشفر بس
- **Private key**: بتخبيه. هو الوحيد اللي بيفك

لو شفرت حاجة بال public key، حتى انت نفسك مش هتقدر تفكها. بس صاحب ال private key يقدر

ده بالظبط اللي ال ransomware محتاجه: بيحط ال public key جوا ال binary. بيشفر بيه. ال private key عند ال attacker بس على ال C2 server. حتى لو ال incident responder فكك ال binary واستخرج ال public key، مش هيقدر يعمل بيه حاجة

## الرياضيات

ال RSA مبني على حقيقة رياضية: ضرب رقمين prime كبار في بعض سهل، بس انك ترجع من الناتج للرقمين (factorization) صعب جدا

```
p = prime كبير
q = prime كبير
n = p × q

ايجاد n من p و q: عملية ضرب واحدة
ايجاد p و q من n: مفيش طريقة سريعة معروفة
```

ده اسمه ال trapdoor function: سهل في اتجاه، صعب في الاتجاه التاني

### توليد المفاتيح

1. اختار رقمين prime كبار: p و q
2. احسب n = p × q
3. احسب φ(n) = (p-1) × (q-1). ده Euler's totient function
4. اختار e بحيث يكون coprime مع φ(n). عادة e = 65537 (0x10001)
5. احسب d بحيث يكون e × d ≡ 1 (mod φ(n)). ده ال modular inverse

ال public key هو (n, e)
ال private key هو (n, d)

### التشفير والفك

```
encryption:  ciphertext = plaintext^e mod n
decryption:  plaintext = ciphertext^d mod n
```

ال math بيضمن ان (m^e)^d mod n = m. بس بس لو عندك d (ال private key)

### ليه صعب تكسره

عشان تحسب d محتاج تعرف φ(n) وعشان تعرف φ(n) محتاج تعرف p و q. وعشان تعرف p و q من n محتاج تعمل factorization لرقم ضخم

RSA-2048 معناه ان n حجمه 2048 bit. ده رقم من 617 digit. اسرع خوارزمية معروفة لل factorization (General Number Field Sieve) على اقوى supercomputer في العالم هتاخد وقت اكتر من عمر الكون

## حجم ال Key

ال RSA keys كبيرة مقارنة بال symmetric keys:

```
AES-256:     32 bytes (256 bit)
RSA-2048:    256 bytes (2048 bit) لل public key modulus
RSA-4096:    512 bytes (4096 bit)
```

ال ransomware غالبا بيستخدم RSA-2048 او RSA-4096. الاتنين مش قابلين لل brute force بال technology الحالية

## ال RSA بطيء

هنا المشكلة العملية: ال RSA بطيء. بطيء جدا

ال modular exponentiation على ارقام بحجم 2048 bit عملية ثقيلة. على processor حديث:

```
AES-256-CBC:    ~1 GB/sec (مع AES-NI)
RSA-2048:       ~500 KB/sec
```

ال RSA ابطأ من AES بحوالي 1000 مرة

ده معناه ان تشفير ملف واحد حجمه 1 GB بال RSA هياخد ~30 دقيقة. ال ransomware محتاج يشفر مئات الملفات في دقائق. مستحيل يستخدم RSA لل file encryption

وكمان في limit على حجم ال data اللي RSA يقدر يشفرها:

```
RSA-2048 مع OAEP padding:
max plaintext = 256 - 66 = 190 bytes
```

190 bytes بس. مش هتشفر بيهم ملف، بالعافية تشفر بيهم سطر واحد من text

## ال Hybrid Scheme

ال RSA لوحده مش كافي وال AES لوحده مش كافي. بس الاتنين مع بعض بيحلوا المشكلة

الفكرة بسيطة:

```
1. ولد AES key عشوائي (32 bytes)
2. شفر الملف بال AES key (سريع)
3. شفر ال AES key نفسه بال RSA public key (190 bytes بس، يقدر عليها)
4. خزن ال encrypted AES key جنب الملف المشفر
```

كده:
- ال file encryption سريع (AES)
- ال AES key مشفر بال RSA public key
- محدش يقدر يفك ال AES key غير صاحب ال RSA private key
- حتى لو ال incident responder لاقى ال encrypted AES key، من غير ال private key مش هيعمل بيه حاجة

ده ال hybrid encryption scheme وهو اللي كل ransomware حقيقي بيستخدمه

## ال Key Hierarchy

في ال ransomware المتقدم ال key hierarchy بيكون اعقد من كده:

```
Master RSA Key (عند ال attacker على ال C2)
  │
  ├── Per-Victim RSA Key
  │     ال ransomware بيولد RSA pair على جهاز الضحية
  │     ال private key بتاع الضحية بيتشفر بال master public key
  │     وبيتخزن في ال ransom note او في registry
  │
  │     Per-Victim Private Key
  │       │
  │       ├── File 1: AES key → encrypted with victim's RSA public
  │       ├── File 2: AES key → encrypted with victim's RSA public
  │       └── File N: AES key → encrypted with victim's RSA public
```

ليه التعقيد ده؟

لو كل الملفات مشفرة بنفس ال AES key وال key مشفر بال master RSA: لو ضحية واحدة دفعت وسربت ال AES key، كل الضحايا يقدروا يفكوا بيه (لو بالصدفة اتولد نفس ال key). مع per-victim RSA pair كل ضحية مفتاحها مختلف

وكمان لو كل الملفات بنفس ال AES key: لو ال incident responder لاقى ال key في ال memory (قبل ما ال ransomware يخلص ويمسحه)، كل الملفات ترجع. مع per-file AES key كل ملف مفتاحه مختلف

## ال Padding في RSA

ال RSA الخام (textbook RSA) فيه مشاكل. لو m = 0 ال ciphertext = 0. لو m = 1 ال ciphertext = 1. لو شفرت نفس ال plaintext مرتين بنفس ال public key النتيجة نفسها (deterministic)

عشان كده ال RSA في الواقع بيستخدم padding scheme. الاتنين المشهورين:

**PKCS#1 v1.5**: القديم. بيضيف random bytes قبل ال plaintext. المشكلة: Bleichenbacher attack من 1998 بيستغل ان ال server بيقولك لو ال padding صح ولا غلط (زي padding oracle بتاع CBC)

**OAEP** (Optimal Asymmetric Encryption Padding): الاحدث. بيستخدم hash function وبيعمل masking لل plaintext قبل ال RSA operation. مفيهوش مشكلة Bleichenbacher

ال ransomware المحترم بيستخدم OAEP. اللي بيستخدم PKCS#1 v1.5 مش بالضرورة vulnerable عشان مفيش server بيرد عليك بال padding status، بس ده بيوريك ان ال developer مش متابع

## اخطاء ال RSA في ال Ransomware

بعض ال ransomware غلط في ال RSA implementation وده فتح ال باب لل decryption من غير دفع:

**ال private key متخزن على الجهاز**: بعض ال ransomware القديم كان بيخزن ال RSA private key في registry او في ملف على ال disk من غير ما يشفره. ال incident responder لاقاه وفك كل الملفات

**ال key generation ضعيف**: لو ال random number generator اللي بيولد p و q مش cryptographically secure، ال primes بتكون predictable. في حالات، ال researchers قدروا يخمنوا ال primes ويحسبوا ال private key

**نفس ال AES key لكل الملفات**: بعض ال ransomware بيولد AES key واحد ويشفر بيه كل الملفات. لو ال key لسه في ال memory وعملت memory dump قبل ما ال process يخلص، رجعت كل حاجة

**ال key في ال memory طويل**: ال key المفروض يتمسح من ال memory اول ما يخلص تشفير. بعض ال ransomware بيسيبه وبيكمل شغل تاني. اي memory forensics tool يقدر يستخرجه

**CryptGenRandom بدل BCryptGenRandom**: على Windows، CryptGenRandom هو ال legacy API لل random numbers. BCryptGenRandom هو ال modern. الاتنين secure بس بعض ال ransomware بيستخدم functions اضعف (rand() مثلا) وده كارثي

## ال RSA في ال Incident Response

لما بتحلل ransomware sample وبتدور على فرصة لل decryption:

1. ابحث عن ال RSA public key في ال binary. غالبا بيكون embedded ك PEM او ك DER blob
2. شوف ال key hierarchy: في per-victim RSA ولا مباشرة master RSA على الملفات؟
3. لو per-victim: فين ال encrypted private key؟ في ال ransom note؟ في registry؟ في ملف منفصل؟
4. لو ال private key مش مشفر (غلطة ال developer): خلاص
5. لو مشفر: محتاج ال master private key وده عند ال attacker بس
6. اعمل memory dump لو ال process لسه شغال. دور على ال AES keys في ال heap
7. شوف ال key generation: بيستخدم ايه لل random numbers؟ لو ضعيف ممكن تعيد توليد ال keys

## الربط

دلوقتي فهمنا ال asymmetric encryption وليه ال ransomware محتاجه وازاي ال hybrid scheme بيشتغل

بس RSA مش ال asymmetric cipher الوحيد. في approach تاني مبني على elliptic curves وبيدي نفس ال security بمفاتيح اصغر بكتير. ده موضوع المقال الجاي
