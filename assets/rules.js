// Detection rules: edit or add patterns here (Arabic / Darija / French / English)
window.RULES = {
  keywords: [
    { cat:"urgency", tone:"mid", weight:12, label:"Urgency", why:"Urgency: scammers pressure you to act before you think.",
      patterns:["عاجل","فورا","فوراً","في أقرب وقت","خلال 24 ساعة","خلال 24 ساعه","دابا","urgent","immédiatement","immediatement","dans les 24h","dernier avertissement","act now","immediately","within 24 hours","last warning"] },
    { cat:"account", tone:"hi", weight:20, label:"Account threat", why:"Account threat: a very common phishing tactic.",
      patterns:["تم إيقاف حسابك","تم ايقاف حسابك","حسابك موقوف","حسابك معلق","تأكيد حسابك","تحديث بياناتك","compte suspendu","compte bloqué","compte bloque","vérifiez votre compte","verifiez votre compte","mettre à jour vos informations","account suspended","account locked","verify your account","confirm your identity","unusual activity"] },
    { cat:"credentials", tone:"hi", weight:30, label:"Sensitive data request", why:"Asks for sensitive data (OTP, password, card). Legitimate organizations never ask for these by message.",
      patterns:["كلمة السر","كلمة المرور","رمز التحقق","رمز التاكيد","رقم البطاقة","الرقم السري","code otp","otp","cvv","mot de passe","numéro de carte","numero de carte","code secret","password","card number","pin code"] },
    { cat:"prize", tone:"mid", weight:20, label:"Prize / reward", why:"Unexpected prize or reward: a classic scam bait.",
      patterns:["ربحت","فزت","جائزة","جائزتك","مبروك","félicitations","felicitations","vous avez gagné","vous avez gagne","tirage au sort","you won","you have won","lottery","congratulations","claim your prize"] },
    { cat:"payment", tone:"hi", weight:25, label:"Risky payment", why:"Requests a hard-to-reverse payment (crypto, gift card, anonymous transfer).",
      patterns:["western union","moneygram","bitcoin","usdt","crypto","gift card","carte cadeau","wire transfer","تحويل مبلغ","حول لي","ارسل المبلغ","frais de dossier","frais de livraison","pay a small fee"] },
    { cat:"authority", tone:"mid", weight:10, label:"Authority claim", why:"Claims to be an authority (bank, police, tax office, delivery company).",
      patterns:["الشرطة","النيابة العامة","الضرائب","الضمان الاجتماعي","cnss","dgi","la police","gendarmerie","impôts","impots","amendes","your bank","irs","customs fee","colis en attente","your package","طردك"] }
  ],
  brands: [
    { name:"paypal", domains:["paypal.com"] }, { name:"binance", domains:["binance.com"] },
    { name:"amazon", domains:["amazon.com","amazon.fr","amazon.co.uk"] }, { name:"facebook", domains:["facebook.com","fb.com"] },
    { name:"instagram", domains:["instagram.com"] }, { name:"google", domains:["google.com"] },
    { name:"apple", domains:["apple.com"] }, { name:"netflix", domains:["netflix.com"] },
    { name:"whatsapp", domains:["whatsapp.com"] }, { name:"dhl", domains:["dhl.com"] },
    { name:"inwi", domains:["inwi.ma"] }, { name:"orange", domains:["orange.ma","orange.com","orange.fr"] },
    { name:"iam", domains:["iam.ma","maroctelecom.ma"] }, { name:"cih", domains:["cihbank.ma"] },
    { name:"attijari", domains:["attijariwafabank.com","attijariwafa.com"] }, { name:"cashplus", domains:["cashplus.ma"] },
    { name:"barid", domains:["barid.ma","poste.ma"] }, { name:"amana", domains:["amana.ma"] }
  ],
  shorteners: ["bit.ly","tinyurl.com","t.co","cutt.ly","rb.gy","is.gd","goo.gl","ow.ly","shorturl.at","tiny.cc"],
  badTlds: ["xyz","top","click","link","live","icu","shop","site","online","tk","cc","buzz","cfd","sbs"]
};
