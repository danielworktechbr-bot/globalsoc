"""Catálogo de fontes. status: operational = conector implementado e testado;
registered = cadastrada, ainda sem conector (não declarar como integrada)."""
SOURCES = [
 # id, nome, país, região, org, categoria, idioma, url, método, status, confiabilidade
 ("cisa-kev","CISA Known Exploited Vulnerabilities","US","América do Norte","CISA","vulnerabilidades","en","https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json","json","operational","alta"),
 ("first-epss","FIRST EPSS","US","Global","FIRST","vulnerabilidades","en","https://api.first.org/data/v1/epss","rest","operational","alta"),
 ("nvd","NVD — National Vulnerability Database","US","América do Norte","NIST","vulnerabilidades","en","https://services.nvd.nist.gov/rest/json/cves/2.0","rest","operational","alta"),
 ("osv","OSV — Open Source Vulnerabilities","US","Global","Google","vulnerabilidades","en","https://api.osv.dev/v1","rest","operational","alta"),
 ("github-advisories","GitHub Security Advisories","US","Global","GitHub","vulnerabilidades","en","https://api.github.com/advisories","rest","operational","alta"),
 ("cisa-advisories","CISA Advisories","US","América do Norte","CISA","cert-governo","en","https://www.cisa.gov/cybersecurity-advisories/all.xml","rss","operational","alta"),
 ("cert-br","CERT.br","BR","América Latina","NIC.br","cert-governo","pt","https://www.cert.br/rss/certbr-rss.xml","rss","operational","alta"),
 ("sans-isc","SANS Internet Storm Center","US","Global","SANS","pesquisa","en","https://isc.sans.edu/rssfeed.xml","rss","operational","alta"),
 ("unit42","Palo Alto Unit 42","US","Global","Palo Alto Networks","pesquisa","en","https://unit42.paloaltonetworks.com/feed/","rss","operational","alta"),
 ("eset","ESET WeLiveSecurity","SK","Europa","ESET","pesquisa","en","https://www.welivesecurity.com/feed/","rss","operational","alta"),
 ("kaspersky","Kaspersky Blog","RU","Europa","Kaspersky","pesquisa","en","https://www.kaspersky.com/blog/feed/","rss","operational","média-alta"),
 ("ncsc-uk","NCSC UK","GB","Europa","NCSC","cert-governo","en","https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml","rss","operational","alta"),
 # Cadastradas — conector pendente de validação de licença/limites/autenticação
 ("ctir-gov","CTIR Gov","BR","América Latina","GSI/PR","cert-governo","pt","https://www.gov.br/ctir","html","registered","alta"),
 ("cert-in","CERT-In","IN","Ásia","MeitY","cert-governo","en","https://www.cert-in.org.in","html","registered","alta"),
 ("cncert","CNCERT/CC","CN","Ásia","CNCERT","cert-governo","zh","https://www.cert.org.cn","html","registered","média"),
 ("cert-gov-ru","CERT.GOV.RU","RU","Europa","FSTEC","cert-governo","ru","https://cert.gov.ru","html","registered","média"),
 ("jpcert","JPCERT/CC","JP","Ásia","JPCERT","cert-governo","ja","https://www.jpcert.or.jp","html","registered","alta"),
 ("kisa","KISA KrCERT","KR","Ásia","KISA","cert-governo","ko","https://www.krcert.or.kr","html","registered","alta"),
 ("enisa","ENISA","EU","Europa","ENISA","cert-governo","en","https://www.enisa.europa.eu","html","registered","alta"),
 ("bsi","BSI Alemanha","DE","Europa","BSI","cert-governo","de","https://www.bsi.bund.de","html","registered","alta"),
 ("anssi","ANSSI França","FR","Europa","ANSSI","cert-governo","fr","https://cyber.gouv.fr","html","registered","alta"),
 ("acsc","ACSC Austrália","AU","Oceania","ASD","cert-governo","en","https://www.cyber.gov.au","html","registered","alta"),
 ("ccc-ca","Canadian Cyber Centre","CA","América do Norte","CSE","cert-governo","en","https://www.cyber.gc.ca","html","registered","alta"),
 ("cert-polska","CERT Polska","PL","Europa","NASK","cert-governo","pl","https://cert.pl","html","registered","alta"),
 ("hkcert","HKCERT","HK","Ásia","HKPC","cert-governo","zh","https://www.hkcert.org","html","registered","alta"),
 ("csa-sg","CSA Singapore","SG","Ásia","CSA","cert-governo","en","https://www.csa.gov.sg","html","registered","alta"),
 ("cnvd","CNVD","CN","Ásia","CNCERT","vulnerabilidades","zh","https://www.cnvd.org.cn","html","registered","média"),
 ("bdu-fstec","BDU/FSTEC","RU","Europa","FSTEC","vulnerabilidades","ru","https://bdu.fstec.ru","html","registered","média"),
 ("euvd","EUVD","EU","Europa","ENISA","vulnerabilidades","en","https://euvd.enisa.europa.eu","rest","registered","alta"),
 ("otx","AlienVault OTX","US","Global","LevelBlue","threat-intel","en","https://otx.alienvault.com","rest","registered","média-alta"),
 ("threatfox","ThreatFox","CH","Global","abuse.ch","threat-intel","en","https://threatfox.abuse.ch","rest","registered","média-alta"),
 ("urlhaus","URLhaus","CH","Global","abuse.ch","threat-intel","en","https://urlhaus.abuse.ch","rest","registered","média-alta"),
 ("malwarebazaar","MalwareBazaar","CH","Global","abuse.ch","threat-intel","en","https://bazaar.abuse.ch","rest","registered","média-alta"),
 ("shadowserver","Shadowserver","US","Global","Shadowserver","threat-intel","en","https://www.shadowserver.org","rest","registered","alta"),
 ("greynoise","GreyNoise","US","Global","GreyNoise","threat-intel","en","https://www.greynoise.io","rest","registered","média-alta"),
 ("talos","Cisco Talos","US","Global","Cisco","pesquisa","en","https://blog.talosintelligence.com","rss","registered","alta"),
 ("mandiant","Mandiant / Google Threat Intel","US","Global","Google","pesquisa","en","https://cloud.google.com/blog/topics/threat-intelligence","rss","registered","alta"),
 ("crowdstrike","CrowdStrike Blog","US","Global","CrowdStrike","pesquisa","en","https://www.crowdstrike.com/blog","rss","registered","alta"),
 ("project-zero","Google Project Zero","US","Global","Google","pesquisa","en","https://projectzero.google","html","registered","alta"),
 ("positive-tech","Positive Technologies","RU","Europa","Positive Technologies","pesquisa","en","https://www.ptsecurity.com","html","registered","média"),
 ("qi-anxin","Qi-Anxin","CN","Ásia","Qi-Anxin","pesquisa","zh","https://www.qianxin.com","html","registered","média"),
 ("seqrite","Seqrite","IN","Ásia","Quick Heal","pesquisa","en","https://www.seqrite.com","html","registered","média"),
]
FIELDS = ("id","name","country","region","organization","category","language","url","method","status","reliability")
def sources():
    return [dict(zip(FIELDS, s)) for s in SOURCES]
def operational():
    return [s for s in sources() if s["status"] == "operational"]
