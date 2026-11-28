## ال Hybrid Scheme: كل القطع مع بعض

خمس مقالات واحنا بنبني ال pieces واحدة واحدة. ال AES وال modes بتاعته. ال ChaCha20. ال RSA. ال Elliptic Curves. كل واحد فيهم بيحل جزء من المشكلة بس مش المشكلة كلها

المقال ده بيربطهم. هنشوف ازاي ال ransomware الحقيقي بيبني ال encryption pipeline كاملة من اول لحظة ما بيشتغل لحد ما اخر ملف يتشفر

## ال Full Pipeline

ال ransomware المحترم بيعمل الخطوات دي بالترتيب:

```
قبل ال deployment (على جهاز ال attacker):
  1. ولد master ECDH key pair
  2. حط ال master public key في ال binary
  3. خبي ال master private key على ال C2

على جهاز الضحية:
  4. ولد victim ECDH key pair
  5. احسب shared_secret = ECDH(victim_private, master_public)
  6. امسح ال victim_private من ال memory
  7. خزن ال victim_public (هيتبعت لل attacker بعدين)
  
  لكل ملف:
    8. ولد file_key عشوائي (32 bytes لل AES-256 او ChaCha20)
    9. ولد IV/nonce عشوائي
    10. شفر الملف بال file_key
    11. شفر ال file_key بمفتاح مشتق من ال shared_secret
    12. اكتب ال encrypted file_key وال IV في ال file footer
    13. امسح ال file_key وال plaintext من ال memory
```

ال shared_secret في خطوة 5 مش بيتستخدم مباشرة كمفتاح. بيتمرر على Key Derivation Function الاول

## Key Derivation Functions

ال shared secret اللي طالع من ECDH هو x-coordinate بتاع نقطة على ال curve. ده رقم، مش مفتاح تشفير

ال Key Derivation Function (KDF) بتاخد ال raw secret ده وبتحوله لمفتاح (او اكتر من مفتاح) بالطول والخصائص المطلوبة

### HKDF

اشهر KDF بيتستخدم دلوقتي. مبني على HMAC ومتقسم لخطوتين:

**Extract**: بياخد ال raw key material وبيحوله لـ pseudorandom key (PRK) بطول ثابت
```
PRK = HMAC-SHA256(salt, shared_secret)
```

ال salt ممكن يكون random bytes او حتى string ثابتة. لو مفيش salt بيستخدم string من zeros

**Expand**: بياخد ال PRK وبيمدده لاي طول محتاجه
```
T(1) = HMAC-SHA256(PRK, info || 0x01)
T(2) = HMAC-SHA256(PRK, T(1) || info || 0x02)
output = T(1) || T(2) || ...
```

ال info هو context string بيفرق بين ال keys المشتقة من نفس ال secret. ممكن تستخدم نفس ال shared secret وتطلع منه encryption key و authentication key مختلفين عن طريق info مختلف

### ليه مش بنستخدم ال shared secret مباشرة

ال shared secret مش uniformly random. هو x-coordinate بتاع نقطة على curve، وده معناه ان بعض ال bit patterns اكثر احتمالا من غيرها. ال KDF بتوزع ال entropy بالتساوي على كل ال bits

وكمان ال KDF بتديك separation: لو محتاج اكتر من key (واحد لل encryption وواحد لل MAC مثلا) بتعملهم derive من نفس ال secret بـ info مختلف بدل ما تستخدم نفس ال key لغرضين

### في ال Ransomware

بعض ال ransomware بيستخدم HKDF. بعضه بيستخدم SHA-256 مباشرة على ال shared secret. بعضه بيستخدم حاجات ابسط (وده مش بالضرورة نقطة ضعف لو ال shared secret اصلا عنده enough entropy)

في ال incident response، لو لاقيت ال shared secret في ال memory، لازم تعرف ال KDF المستخدمة عشان تقدر تشتق نفس ال keys. لو ال ransomware بيستخدم HKDF محتاج تعرف ال salt وال info كمان

## ال File Footer

بعد ما الملف يتشفر، ال ransomware محتاج يخزن metadata عشان ال decryptor يعرف يفكه. ال metadata ده غالبا بيتخزن في footer في اخر الملف

footer نموذجي:

```
Offset    Size      Content
0x00      32        Encrypted file key (AES key مشفر بال derived key)
0x20      12-16     IV / Nonce
0x30      8         Original file size
0x38      4         Magic bytes (signature بتاعة ال ransomware)
0x3C      4         Version number
                    ─────────────
Total:    64 bytes
```

بعض ال ransomware بيخزن ال victim_public في ال footer كمان (عشان ال decryptor يقدر يحسب ال shared secret). بعضه بيخزنه في ملف منفصل او في ال ransom note

ال magic bytes بتساعد ال ransomware يعرف ان الملف اتشفر قبل كده (عشان ميشفرهوش تاني) وبتساعد ال incident responder يعرف ايه ال ransomware family

## Partial Encryption

ملف حجمه 10 GB. لو هتشفره كله ده هياخد وقت. ال ransomware محتاج سرعة: كل ثانية بيقضيها في ال encryption هي ثانية ممكن حد يلاحظه ويفصل ال machine

عشان كده كتير من ال ransomware الحديث بيشفر جزء من الملف بس:

**اول X bytes**: بيشفر اول 1 MB مثلا. كافي ان الملف مش هيفتح ومش هيتعرف عليه. بس ال data بعد اول MB لسه plaintext

**كل N blocks**: بيشفر block كل 10 blocks مثلا (intermittent encryption). اسرع بكتير وال ملف لسه unusable. بس ال plaintext gaps ممكن تكون مفيدة في ال forensics

**على حسب الحجم**: ملفات صغيرة (اقل من 5 MB) بتتشفر كلها. ملفات كبيرة بتتشفر جزئي

BlackCat/ALPHV بيدي ال operator يختار ال encryption mode:
- Full: كل الملف
- SmartPattern: اول + اخر + blocks في النص
- HeadOnly: اول 1 MB
- DotPattern: كل X bytes
- Auto: بيختار على حسب حجم الملف

## ال Encryption Order

مش كل الملفات بنفس الاهمية. ال ransomware الذكي بيعمل prioritization:

```
Priority 1: Documents, databases, source code, project files
Priority 2: Images, videos, archives
Priority 3: Everything else
Skip:       System files, executables, the ransomware itself
```

بيبدا بال documents عشان لو حد فصل ال machine بعد 30 ثانية يكون ال damage اتعمل على الملفات الاهم

بعض ال ransomware بيعمل multi-threading: كل thread بيشفر directory مختلف في نفس الوقت. بيستغل كل ال CPU cores عشان يخلص اسرع

## ال File Extension

بعد التشفير ال ransomware بيغير ال extension:

```
document.docx → document.docx.encrypted
photo.jpg → photo.jpg.LOCKBIT
database.sql → database.sql.[[attacker@email]].basta
```

ده مش encryption. ده cosmetic. بيخلي الضحية يشوف ان ملفاته اتشفرت وبيمنع ال double encryption (ال ransomware بيتجاهل ملفات بال extension بتاعته)

في ال incident response بتستخدم ال extension عشان تعرف ال ransomware family بسرعة قبل ما تعمل full analysis

## الربط

دلوقتي عندنا ال full picture: symmetric encryption لل speed، asymmetric لل key management، KDF لل key derivation، file footer لل metadata، وال practical decisions زي partial encryption وال prioritization

المقال الجاي بيدخل في ال key derivation بتفصيل اكتر: PBKDF2 و scrypt و Argon2 وليه بعض ال ransomware بيستخدمهم (وليه ده غالبا غلط)
