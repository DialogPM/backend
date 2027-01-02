//! What the server writes to a number it has just confirmed, or that sends a code again after that
//! (api/phone_confirm.rs), in the languages of the apps (app/src/locales). A client only names the
//! language: nothing it sends ends up in the message.

type Texts = [(&'static str, &'static str); 46];

/// By language code, English first; `{app}` is the server's name.
const CONFIRMED: Texts = [
    ("en", "Your phone number is now confirmed in {app}."),
    ("ro", "Numărul tău de telefon este acum confirmat în {app}."),
    ("it", "Il tuo numero di telefono è ora confermato in {app}."),
    ("de", "Deine Telefonnummer ist jetzt in {app} bestätigt."),
    ("es", "Tu número de teléfono ya está confirmado en {app}."),
    ("fr", "Votre numéro de téléphone est maintenant confirmé dans {app}."),
    ("pt", "Seu número de telefone agora está confirmado no {app}."),
    ("nl", "Je telefoonnummer is nu bevestigd in {app}."),
    ("pl", "Twój numer telefonu jest teraz potwierdzony w aplikacji {app}."),
    ("tr", "Telefon numaran artık {app} uygulamasında onaylı."),
    ("ru", "Ваш номер телефона теперь подтверждён в {app}."),
    ("uk", "Ваш номер телефону тепер підтверджено в {app}."),
    ("ar", "تم الآن تأكيد رقم هاتفك في {app}."),
    ("fa", "شماره تلفن شما اکنون در {app} تأیید شده است."),
    ("hi", "{app} में अब आपके फ़ोन नंबर की पुष्टि हो गई है।"),
    ("id", "Nomor telepon Anda kini terkonfirmasi di {app}."),
    ("vi", "Số điện thoại của bạn hiện đã được xác nhận trong {app}."),
    ("zh", "你的手机号现已在 {app} 中确认。"),
    ("zh-Hant", "你的電話號碼現已在 {app} 中確認。"),
    ("ja", "{app} で電話番号が確認されました。"),
    ("ko", "이제 {app}에서 전화번호가 확인되었습니다."),
    ("bn", "{app}-এ আপনার ফোন নম্বর এখন নিশ্চিত হয়েছে।"),
    ("bg", "Телефонният ви номер вече е потвърден в {app}."),
    ("fi", "Puhelinnumerosi on nyt vahvistettu {app}-sovelluksessa."),
    ("ur", "{app} میں اب آپ کے فون نمبر کی تصدیق ہو گئی ہے۔"),
    ("ms", "Nombor telefon anda kini disahkan dalam {app}."),
    ("cs", "Vaše telefonní číslo je teď potvrzené v aplikaci {app}."),
    ("hr", "Tvoj telefonski broj sada je potvrđen u aplikaciji {app}."),
    ("sq", "Numri yt i telefonit tani është i konfirmuar në {app}."),
    ("uz", "Telefon raqamingiz endi {app} ilovasida tasdiqlandi."),
    ("el", "Ο αριθμός τηλεφώνου σας επιβεβαιώθηκε στο {app}."),
    ("hu", "A telefonszámod mostantól meg van erősítve a(z) {app} alkalmazásban."),
    ("lv", "Jūsu tālruņa numurs tagad ir apstiprināts lietotnē {app}."),
    ("am", "የስልክ ቁጥርዎ አሁን በ{app} ተረጋግጧል።"),
    ("th", "ยืนยันหมายเลขโทรศัพท์ของคุณใน {app} แล้ว"),
    ("he", "מספר הטלפון שלכם מאושר עכשיו ב-{app}."),
    ("sw", "Nambari yako ya simu sasa imethibitishwa katika {app}."),
    ("fil", "Nakumpirma na ang numero ng telepono mo sa {app}."),
    ("ta", "{app} இல் உங்கள் தொலைபேசி எண் இப்போது உறுதிசெய்யப்பட்டுள்ளது."),
    ("sv", "Ditt telefonnummer är nu bekräftat i {app}."),
    ("da", "Dit telefonnummer er nu bekræftet i {app}."),
    ("nb", "Telefonnummeret ditt er nå bekreftet i {app}."),
    ("sk", "Vaše telefónne číslo je teraz potvrdené v aplikácii {app}."),
    ("sr-Latn", "Tvoj broj telefona je sada potvrđen u aplikaciji {app}."),
    ("kk", "Телефон нөміріңіз енді {app} қолданбасында расталды."),
    ("te", "{app} లో మీ ఫోన్ నంబర్ ఇప్పుడు నిర్ధారించబడింది."),
];

/// The same for a number that was confirmed before.
const ALREADY: Texts = [
    ("en", "Your phone number is already confirmed in {app}."),
    ("ro", "Numărul tău de telefon este deja confirmat în {app}."),
    ("it", "Il tuo numero di telefono è già confermato in {app}."),
    ("de", "Deine Telefonnummer ist bereits in {app} bestätigt."),
    ("es", "Tu número de teléfono ya estaba confirmado en {app}."),
    ("fr", "Votre numéro de téléphone est déjà confirmé dans {app}."),
    ("pt", "Seu número de telefone já está confirmado no {app}."),
    ("nl", "Je telefoonnummer is al bevestigd in {app}."),
    ("pl", "Twój numer telefonu jest już potwierdzony w aplikacji {app}."),
    ("tr", "Telefon numaran {app} uygulamasında zaten onaylı."),
    ("ru", "Ваш номер телефона уже подтверждён в {app}."),
    ("uk", "Ваш номер телефону вже підтверджено в {app}."),
    ("ar", "رقم هاتفك مؤكد بالفعل في {app}."),
    ("fa", "شماره تلفن شما از قبل در {app} تأیید شده است."),
    ("hi", "{app} में आपके फ़ोन नंबर की पुष्टि पहले ही हो चुकी है।"),
    ("id", "Nomor telepon Anda sudah terkonfirmasi di {app}."),
    ("vi", "Số điện thoại của bạn đã được xác nhận trong {app} từ trước."),
    ("zh", "你的手机号此前已在 {app} 中确认。"),
    ("zh-Hant", "你的電話號碼先前已在 {app} 中確認。"),
    ("ja", "電話番号はすでに {app} で確認済みです。"),
    ("ko", "전화번호가 이미 {app}에서 확인되었습니다."),
    ("bn", "{app}-এ আপনার ফোন নম্বর আগেই নিশ্চিত হয়েছে।"),
    ("bg", "Телефонният ви номер вече беше потвърден в {app}."),
    ("fi", "Puhelinnumerosi on jo vahvistettu {app}-sovelluksessa."),
    ("ur", "{app} میں آپ کے فون نمبر کی تصدیق پہلے ہی ہو چکی ہے۔"),
    ("ms", "Nombor telefon anda sudah pun disahkan dalam {app}."),
    ("cs", "Vaše telefonní číslo už je v aplikaci {app} potvrzené."),
    ("hr", "Tvoj telefonski broj već je potvrđen u aplikaciji {app}."),
    ("sq", "Numri yt i telefonit është tashmë i konfirmuar në {app}."),
    ("uz", "Telefon raqamingiz {app} ilovasida allaqachon tasdiqlangan."),
    ("el", "Ο αριθμός τηλεφώνου σας είναι ήδη επιβεβαιωμένος στο {app}."),
    ("hu", "A telefonszámod már meg van erősítve a(z) {app} alkalmazásban."),
    ("lv", "Jūsu tālruņa numurs jau ir apstiprināts lietotnē {app}."),
    ("am", "የስልክ ቁጥርዎ አስቀድሞ በ{app} ተረጋግጧል።"),
    ("th", "หมายเลขโทรศัพท์ของคุณได้รับการยืนยันใน {app} อยู่แล้ว"),
    ("he", "מספר הטלפון שלכם כבר מאושר ב-{app}."),
    ("sw", "Nambari yako ya simu tayari imethibitishwa katika {app}."),
    ("fil", "Dati nang nakumpirma ang numero ng telepono mo sa {app}."),
    ("ta", "{app} இல் உங்கள் தொலைபேசி எண் ஏற்கனவே உறுதிசெய்யப்பட்டுள்ளது."),
    ("sv", "Ditt telefonnummer är redan bekräftat i {app}."),
    ("da", "Dit telefonnummer er allerede bekræftet i {app}."),
    ("nb", "Telefonnummeret ditt er allerede bekreftet i {app}."),
    ("sk", "Vaše telefónne číslo je už potvrdené v aplikácii {app}."),
    ("sr-Latn", "Tvoj broj telefona je već potvrđen u aplikaciji {app}."),
    ("kk", "Телефон нөміріңіз {app} қолданбасында бұрыннан расталған."),
    ("te", "{app} లో మీ ఫోన్ నంబర్ ఇప్పటికే నిర్ధారించబడింది."),
];

/// The code of our language that `lang` names, None when there is none.
pub fn known(lang: &str) -> Option<&'static str> {
    CONFIRMED.iter().map(|(code, _)| *code).find(|code| code.eq_ignore_ascii_case(lang))
}

/// "Your phone number is now confirmed in …", in English unless `lang` is one of ours.
pub fn confirmed(lang: Option<&str>, app: &str) -> String {
    text(&CONFIRMED, lang, app)
}

/// "Your phone number is already confirmed in …", likewise.
pub fn already_confirmed(lang: Option<&str>, app: &str) -> String {
    text(&ALREADY, lang, app)
}

fn text(texts: &Texts, lang: Option<&str>, app: &str) -> String {
    texts.iter().find(|(code, _)| Some(*code) == lang).unwrap_or(&texts[0]).1.replace("{app}", app)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_language_of_the_apps_has_its_text() {
        let mut ours: Vec<String> = CONFIRMED.iter().map(|(code, _)| code.to_string()).collect();
        ours.sort();
        // Not there when the server is built on its own.
        if let Ok(dir) = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../app/src/locales")) {
            let mut theirs: Vec<String> =
                dir.filter_map(|f| f.unwrap().file_name().to_str().and_then(|n| n.strip_suffix(".json")).map(String::from)).collect();
            theirs.sort();
            assert_eq!(ours, theirs);
        }
        assert!(CONFIRMED.iter().map(|(code, _)| code).eq(ALREADY.iter().map(|(code, _)| code)));
        let all = || CONFIRMED.into_iter().chain(ALREADY);
        let texts: std::collections::HashSet<&str> = all().map(|(_, text)| text).collect();
        assert_eq!(texts.len(), all().count(), "one is a copy of another");
        for (code, text) in all() {
            assert!(code.len() <= 8 && text.matches("{app}").count() == 1, "{code}");
        }
    }

    #[test]
    fn english_unless_the_language_is_known() {
        assert_eq!(confirmed(Some("ro"), "Dialog"), "Numărul tău de telefon este acum confirmat în Dialog.");
        assert_eq!(already_confirmed(Some("ro"), "Dialog"), "Numărul tău de telefon este deja confirmat în Dialog.");
        for none in [None, Some("xx"), Some("")] {
            assert_eq!(already_confirmed(none, "Dialog"), "Your phone number is already confirmed in Dialog.");
            assert_eq!(confirmed(none, "Dialog"), "Your phone number is now confirmed in Dialog.");
        }
        assert_eq!((known("ro"), known("zh-hant"), known("sr-Latn")), (Some("ro"), Some("zh-Hant"), Some("sr-Latn")));
        for none in ["", "xx", "ro\n", "Your account is blocked"] {
            assert_eq!(known(none), None);
        }
    }
}
