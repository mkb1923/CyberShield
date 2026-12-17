const guide:Record<string,string[]>={
 listed_ip:["T1071 (uygulama protokolü varsa)","Liste kaynağını ve trafik yönünü doğrulayın. Zararlı bağlantıyı engelleyin."], brute_force:["T1110.001","Kaynak IP’yi doğrulayın. Denemeleri sınırlayın ve başarılı girişleri inceleyin."],
 password_spraying:["T1110.003","Hedef hesapları listeleyin. Şüpheli oturumları sonlandırın ve MFA denetleyin."],
 success_after_failures:["T1078","Girişi hesap sahibiyle doğrulayın. Yetkisizse oturumları iptal edip parolayı yenileyin."],
 web_denied:["T1110","Erişim reddi nedenlerini inceleyin. Otomatik denemeleri hız sınırıyla kısıtlayın."],
 web_scan:["T1595.003","Taranan yolları ve başarılı yanıtları inceleyin. Açık dizinleri kısıtlayın."],
 web_path:["T1190","Yanıtı ve uygulama günlüklerini inceleyin. Açığa çıkan sırları yenileyin."]
}
export function Guide({rule}:{rule:string}){
 const g=guide[rule]
 return g?<p><strong>MITRE ATT&CK · olası {g[0]}</strong><br/>{g[1]}</p>:null
}
