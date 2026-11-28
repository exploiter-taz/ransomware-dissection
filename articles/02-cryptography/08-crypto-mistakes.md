## الغلطات اللي بتكسر ال Ransomware

سبع مقالات وانت بتبني فهمك لل crypto من تحت. ال symmetric ciphers وال asymmetric schemes وال hybrid construction وال key derivation. كل ده ال theory الصح

بس ال ransomware developers مش cryptographers. بيبنوا ال encryption pipeline بفهم ناقص او بتسرع. والغلطة الواحدة في ال crypto ممكن تكسر كل حاجة

المقال ده بيمشي على ال mistakes الحقيقية اللي حصلت في ransomware حقيقي واتكسر بسببها

## الغلطة الاولى: ال Key مش عشوائي

ال encryption key لازم يكون unpredictable. يتولد من cryptographic random number generator (CSPRNG). على Windows ده معناه CryptGenRandom او BCryptGenRandom

بعض ال ransomware استخدم حاجات تانية:

**rand() و srand(time(NULL))**: ال C standard library. ال seed هو ال timestamp بالثانية. لو عرفت امتى ال ransomware اشتغل (من ال file timestamps مثلا) عندك نطاق صغير من ال seeds تجربهم. كل seed بيطلع نفس ال sequence من ال random numbers. بتولد ال keys كلها

Apocalypse ransomware عمل كده بالظبط. ال key كان مشتق من timestamp. ال researchers في Emsisoft عملوا decryptor في ايام

**GetTickCount()**: بيرجع عدد ال milliseconds من وقت ما ال machine اشتغلت. لو عرفت ال uptime (من ال event logs مثلا) عندك 1000 قيمة بس تجربها لكل ثانية

**ال PID كـ seed**: بعض ال ransomware بيستخدم ال process ID كجزء من ال seed. ال PID مداه محدود (0-65535 على Windows) وممكن تعرفه من ال event logs

ال pattern واحد: اي حاجة غير CSPRNG هي predictable ولو predictable يبقى breakable

## الغلطة التانية: نفس ال Key لكل الملفات

ال ransomware المحترم بيولد key مختلف لكل ملف. بس ده بياخد وقت (key generation + key encryption لكل ملف)

بعض ال ransomware بيختصر: key واحد لكل الملفات. او key واحد لكل ال session

ال مشكلة: ال key بيفضل في ال memory طول ما ال ransomware شغال. لو عملت memory dump قبل ما ال process يخلص (او حتى بعده لو ال memory مش اتكتب فوقها) ممكن تلاقي ال key. ولو لاقيت key واحد رجعت كل الملفات

مع per-file keys، حتى لو لاقيت key واحد في ال memory، رجعت ملف واحد بس

WannaCry كان بيولد per-file RSA key pair. ال implementation كان صح من الناحية دي. بس ال private key كان بيتمسح من ال memory بشكل مش كامل (ال CryptDestroyKey مكنش بيعمل zero لل memory)، وده خلى ال researchers يلاقوه

## الغلطة التالتة: ال Key مش بيتمسح

بعد ما ال key يخلص شغله المفروض يتمسح من ال memory. مش بس free() (دي بترجع ال memory لل heap بس القيمة لسه موجودة). لازم يتعمل zero لل bytes الاول:

```
SecureZeroMemory(key_buffer, key_length);
free(key_buffer);
```

بعض ال ransomware بيعمل free() بس. بعضه مش بيعمل حتى free(). ال key بيفضل في ال heap

ال Petya/NotPetya كان عنده bug مشهور: ال Salsa20 key كان بيتولد على ال stack في function. ال function بترجع بس ال stack frame مش بيتعمله zero. ال key لسه في ال memory لحد ما حاجة تانية تكتب فوقه

ال WannaCry case اشهر: Adrien Guinet عمل tool اسمها WannaKey بتدور على ال prime numbers بتاعة ال RSA key في ال process memory. على Windows XP بالذات، ال memory اللي CryptDestroyKey عملها free مكنش حد كتب فوقها بسرعة، فال primes لسه موجودة

## الغلطة الرابعة: ECB Mode

اتكلمنا عنه في مقال ال AES modes. ال ECB بيشفر كل block لوحده: نفس ال plaintext block بيدي نفس ال ciphertext block

ده معناه ان ال patterns في ال data بتبان في ال ciphertext. مش هتقدر تفك الملف بس هتعرف حاجات عنه. وفي بعض ال file formats (زي ال BMP images) ال patterns واضحة لدرجة ان ال صورة بتبان حتى بعد ال encryption

TeslaCrypt V1 استخدم AES-256-ECB. ال encryption نفسه مكنش breakable بس ال ransomware كان فيه bugs تانية (ال key storage) اللي خلت ال decryption ممكنة. ال ECB كان مؤشر ان ال developer مش فاهم crypto كويس، وده بيخليك تدور على غلطات تانية

## الغلطة الخامسة: Nonce Reuse

في CTR mode وChaCha20، ال nonce لازم يكون unique لكل (key, message) pair. لو استخدمت نفس ال key ونفس ال nonce لملفين مختلفين:

```
C1 = P1 XOR keystream
C2 = P2 XOR keystream (نفس ال keystream عشان نفس ال key + nonce)

C1 XOR C2 = P1 XOR P2
```

لو عرفت P1 (ملف معروف، زي header بتاع file format)، تقدر تحسب P2

ده مش هجوم نظري. لو ال ransomware بيستخدم key واحد لكل الملفات ونفس ال nonce (او nonce counter بيبدا من 0 لكل ملف)، كل ملفين بيتشاركوا نفس ال keystream

ال mitigation بسيطة: per-file random key (كل ملف keystream مختلف) او random nonce لكل ملف. بس بعض ال developers بيستخدموا fixed nonce عشان "ابسط"

## الغلطة السادسة: ال Padding Oracle

ال CBC mode محتاج ال plaintext يكون مقسم blocks متساوية. لو الملف مش مقسم بالظبط، بيتضاف padding (عادة PKCS#7)

وقت ال decryption، ال decryptor بيشيل ال padding. لو ال padding مش صح بيطلع error. ال error ده هو ال oracle: بيقولك حاجة عن ال plaintext

في ال web applications ده ال Vaudenay attack المشهور. في ال ransomware ال scenario مختلف شوية عشان مفيش server بيرد عليك. بس لو ال decryptor (اللي ال attacker بيبعته بعد الدفع) بيعمل validation لل padding وبيرجع error مفصل، ممكن تستغل ده

ده نادر في ال ransomware بس حصل. الاهم ان وجود CBC mode في ransomware (بدل CTR او GCM) بيقولك ان ال developer اختار mode قديم وممكن يكون فيه غلطات تانية

## الغلطة السابعة: ال Encryption مش Authenticated

لو ال ransomware بيستخدم AES-CBC من غير HMAC (مفيش authentication)، تقدر تعدل ال ciphertext وال decryptor مش هيعرف

في ال ransomware ده مش بيكسر ال encryption بس بيفتح باب لحاجات تانية:

**Bit flipping**: في CBC، لو غيرت bit في ال ciphertext block N، ال plaintext block N+1 بيتغير في نفس ال position. لو عارف ال plaintext الاصلي لل block N+1 تقدر تغيره لاي قيمة عاوزها

ده مش هيرجعلك الملف. بس في scenarios معينة (ال ransomware بيشفر database مثلا) ممكن تعدل قيم specific في ال encrypted data

ال takeaway: authenticated encryption (GCM, ChaCha20-Poly1305) بيمنع ال class ده من ال attacks بالكامل

## الغلطة التامنة: ال Custom Crypto

بعض ال ransomware developers بيقرروا يخترعوا ال crypto بتاعهم. مش بيستخدموا AES ولا ChaCha20 ولا اي standard cipher. بيكتبوا XOR-based cipher "خاص" او يعملوا permutation logic من دماغهم

ده دايما breakable

ال Jigsaw ransomware كان بيستخدم .NET built-in AES بس كان بيخزن ال key في ال binary ك hardcoded string. مش custom crypto بالمعنى الحرفي بس نفس ال mentality: "هخبيه وحد هيلاقيه"

ال Hidden Tear (open source ransomware "لاغراض تعليمية") كان بيبعت ال key لل server ك plaintext HTTP request. اي firewall log فيه ال key

ال Hive كان بيستخدم system معقد فيه per-file keys بيتعملها XOR مع master key وبيتخزنوا في الملف. ال researchers في KISA لاحظوا ان ال XOR operation بتسرب enough information عشان يعملوا key recovery. في فبراير 2022 نشروا decryptor

## الغلطة التاسعة: ال Key بيتبعت بشكل غلط

ال ransomware محتاج يوصل ال victim's encrypted key لل attacker عشان يقدر يعمل decrypt بعد الدفع. ال methods:

**HTTP POST**: ابسط طريقة. بس لو ال network traffic اتسجل (proxy logs, IDS) ال key ممكن يتلاقى. بعض ال ransomware القديم بيبعت ال AES key نفسه (مش encrypted) في ال HTTP request

**DNS exfiltration**: بيخبي ال key في DNS queries. ابطأ بس اصعب يتكشف

**ال ransom note**: بيحط ال encrypted key في ال ransom note وبيطلب من الضحية يبعته لل attacker

ال غلطة: بعض ال ransomware بيبعت ال key قبل ما يمسحه من ال local storage. لو ال HTTP request فشل (ال C2 offline، ال firewall blocked) ال key ممكن يكون لسه على الجهاز في مكان ما

ال DMA Locker V3 كان بيخزن ال key في registry entry واضح ومش مشفر. ال researchers لقوه وعملوا decryptor

## ال Pattern

لو بصيت على كل الغلطات دي هتلاحظ حاجة: مفيش غلطة في ال math. محدش كسر AES ولا RSA ولا Curve25519. كل ال breaks جت من:

1. Random ضعيف (predictable keys)
2. Key management (مش بيتمسح، مش بيتخزن صح، بيتبعت plaintext)
3. Mode of operation غلط (ECB، nonce reuse)
4. Custom crypto بدل standard algorithms

ال math صعب تغلط فيه لو استخدمت library. ال implementation سهل تغلط فيه حتى لو فاهم ال math

ده ليه ال crypto analysis في ال incident response مش بيبدأ من ال algorithm. بيبدأ من ال implementation: ازاي ال key اتولد، فين اتخزن، ايه ال mode، هل ال nonce unique، هل ال key اتمسح

## الربط

المقال الجاي بيكمل ال practical side: ازاي تدور على ال key material في memory dump وعلى disk وفي network captures. فين بالظبط تبص ولا تضيع وقتك
