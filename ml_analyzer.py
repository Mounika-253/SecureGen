
import re
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier
from sklearn.neighbors import KNeighborsClassifier

PATTERNS = {
    "SQL Injection": [
        "SELECT * FROM users WHERE name = '" + " + user_input",
        "cursor.execute(query + user_input)",
        "query = 'SELECT * FROM users WHERE id=' + user_id"
    ],
    "Command Injection": [
        "os.system(user_input)",
        "subprocess.call(user_input, shell=True)"
    ],
    "XSS": [
        "element.innerHTML = user_input",
        "document.write(user_input)"
    ],
    "Hardcoded Credentials": [
        "password = 'admin123'",
        "api_key = 'secret123'"
    ]
}

def analyze_ml(code):
    vectorizer = TfidfVectorizer()
    samples = []
    labels = []

    for category, examples in PATTERNS.items():
        for example in examples:
            samples.append(example)
            labels.append(category)

    samples.append("print('Hello World')")
    labels.append("Safe Code")

    X = vectorizer.fit_transform(samples)
    query = vectorizer.transform([code])

    similarity = cosine_similarity(query, X).flatten()
    best_index = similarity.argmax()

    if similarity[best_index] < 0.15 or labels[best_index] == "Safe Code":
        return {
        "detected": False,
        "category": "Safe Code",
        "similarity": round(float(similarity[best_index]), 3),
        "message": "No matching vulnerability pattern detected."
        }

    return {
        "detected": True,
        "category": labels[best_index],
        "similarity": round(float(similarity[best_index]), 3),
        "message": "Potential vulnerability pattern detected."
    }
