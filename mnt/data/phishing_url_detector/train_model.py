import os, pickle
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

DATA = [
('https://www.google.com','Safe'),('https://github.com','Safe'),('https://www.microsoft.com','Safe'),('https://www.wikipedia.org','Safe'),('https://www.python.org','Safe'),
('https://accounts.google.com','Safe'),('https://www.amazon.com','Safe'),('https://www.apple.com','Safe'),('https://www.cloudflare.com','Safe'),('https://www.linkedin.com','Safe'),
('http://secure-login.example.com/verify','Suspicious'),('http://account-update.example.net/login','Suspicious'),('http://verify-user.example.org/confirm','Suspicious'),('http://login-security.example.com/account','Suspicious'),
('http://192.168.1.10/login','Phishing'),('http://paypal-login.example.com/verify/account','Phishing'),('http://bank-secure.example.net/password/update','Phishing'),('http://signin-confirm.example.org/login?user=admin','Phishing'),
('http://free-bonus.example.com/claim-prize','Phishing'),('http://secure-account-verify.example.net/login/password','Phishing'),
]
# Add synthetic variations so the demo model has enough examples to train.
extra=[]
for url,label in DATA:
    extra += [(url.replace('https://','https://www.' if 'www.' not in url else 'https://'),label),
              (url+'?session=12345',label)]
DATA += extra
X=[x for x,_ in DATA]; y=[y for _,y in DATA]
Xtr,Xte,ytr,yte=train_test_split(X,y,test_size=.25,random_state=42,stratify=y)
pipe=Pipeline([('tfidf',TfidfVectorizer(analyzer='char',ngram_range=(2,5),min_df=1)),('clf',LogisticRegression(max_iter=2000,class_weight='balanced'))])
pipe.fit(Xtr,ytr)
print(classification_report(yte,pipe.predict(Xte),zero_division=0))
os.makedirs('model',exist_ok=True)
with open('model/url_model.pkl','wb') as f: pickle.dump(pipe,f)
print('Saved model/url_model.pkl')
