# AI-Based Phishing Website Detection System

A Flask-based web application that analyzes website URLs and identifies potentially fraudulent or phishing websites using machine learning and additional domain intelligence.

The system uses the [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) to train its machine learning model.

## 1. Project Overview

Phishing websites imitate legitimate websites to deceive users into sharing sensitive information. This project provides an automated way to analyze URLs and identify potentially suspicious characteristics.

The application combines three main components:

- **Machine Learning:** Predicts whether a URL is potentially legitimate or phishing.
- **WHOIS Analysis:** Retrieves available domain registration information.
- **DNS Analysis:** Checks domain resolution and available DNS records.

The application also provides a supplementary holistic risk assessment by combining available analysis results.

## 2. How It Works

### Machine Learning Analysis

The original PhiUSIIL dataset contains URL-based features as well as features that require information from the live webpage.

This application uses 32 features that can be extracted from the URL itself. These include:

- URL length and structure
- Character composition
- Encoding characteristics
- Subdomain information
- HTTPS usage
- Suspicious keywords
- Other URL-related indicators

This allows the application to perform its initial prediction without opening or crawling the destination website.

### Dataset Preparation

The original dataset contains 235,795 labeled URL records.

The dataset was examined for duplicate URLs and other potential data-quality issues. A cleaned version containing 235,370 unique URL records was created.

The original dataset was preserved separately.

The training process also applies controlled URL augmentation to reduce dependence on dataset-specific patterns, such as the presence of `www` and URL paths.

### Model

The project uses a Random Forest classifier implemented with scikit-learn.

A domain-aware grouped train/test split was used for the improved candidate model so that URLs belonging to the same domain do not appear in both training and testing partitions.

The original and candidate models were also compared on the same held-out test set.

The recorded same-test results were:

| Metric             | Original Model | Candidate Model |
| ------------------ | -------------: | --------------: |
| Accuracy           |         97.83% |          97.74% |
| Balanced Accuracy  |         97.48% |          97.38% |
| ROC-AUC            |         99.42% |          99.43% |
| Average Precision  |         99.55% |          99.54% |
| Phishing Precision |         99.83% |          99.74% |
| Phishing Recall    |         95.08% |          94.95% |
| Phishing F1-score  |         97.40% |          97.29% |

These results belong to the recorded model comparison experiment. The original model's training provenance has not been fully established, so its metrics should not automatically be interpreted as evidence of superior generalization.

## 3. Additional Detection Logic

### Typosquatting and Brand Impersonation

The feature extraction module includes an additional check for suspicious domain names that closely resemble commonly impersonated brands.

It uses character normalization and bounded edit-distance matching to identify potential brand impersonation.

When a sufficiently close match is detected, the application applies a phishing-probability floor of 93%.

This is a heuristic rule, not proof that a domain is malicious. It may require further testing against false positives and previously unseen domains.

### Public-Suffix-Aware Domain Parsing

The application uses `tldextract` and the Public Suffix List for domain and subdomain parsing.

This supports multi-part suffixes such as:

- `.co.uk`
- `.com.au`
- `.bank.in`

This is more reliable than simply splitting a hostname at every dot.

## 4. Project Structure

```text
phishing-detector/
│
├── app.py
├── enrichment.py
├── feature_extractor.py
├── holistic.py
├── train_model.py
├── requirements.txt
│
├── model/
│   ├── phishing_model.pkl
│   └── phishing_model_grouped_candidate.pkl
│
├── data/
│   ├── raw/
│   └── processed/
│
├── reports/
│
├── docs/
│   └── PROJECT_REPORT.md
│
├── templates/
│   └── index.html
│
├── static/
│   ├── style.css
│   └── app.js
│
└── README.md
```

The actual repository may contain additional notebooks, evaluation scripts, configuration files, and generated reports.

## 5. System Architecture

The application follows this analysis workflow:

1. The user enters a website URL.
2. Flask receives the URL.
3. The feature extraction module generates the 32 URL-based features.
4. The trained Random Forest model generates the initial prediction.
5. The application checks for possible typosquatting.
6. WHOIS and DNS analysis are performed through a separate enrichment endpoint.
7. The holistic scoring module combines available risk information.
8. The frontend displays the results.

The machine learning prediction and domain enrichment are separate operations. Failure of an optional enrichment source should not prevent the initial ML prediction.

## 6. Holistic Risk Assessment

The `holistic.py` module combines machine learning, WHOIS, and DNS information into a separate risk assessment.

The current base weights are:

| Source           | Base Weight |
| ---------------- | ----------: |
| Machine Learning |         75% |
| WHOIS            |         15% |
| DNS              |         10% |
| **Total**        |    **100%** |

### Risk Indicators

- **Machine Learning:** Uses the predicted phishing probability.
- **WHOIS:** Considers domain registration age and available registration information.
- **DNS:** Considers whether the domain resolves and the available DNS information.

### Weight Redistribution

If a source is unavailable, it is excluded from the calculation. The remaining available source weights are normalized before calculating the combined score.

### Escalation Rule

The system includes a typosquatting override. When the brand-impersonation check is triggered, the holistic phishing score is raised to at least 90%.

The system does not automatically classify a website as safe merely because WHOIS or DNS information is available.

### Important Note

The 75/15/10 weights are design choices for the project's aggregation method. They are not independently validated probabilities or experimentally optimized weights.

The holistic score is a supplementary risk indicator and should not be interpreted as a calibrated probability of phishing.

## 7. WHOIS and DNS Enrichment

The `/api/enrich` endpoint performs additional domain analysis independently of the initial ML prediction.

### WHOIS Analysis

WHOIS information may include:

- Registrar
- Domain creation date
- Domain expiration date
- Last updated date
- Domain age
- Organization
- Country
- Name servers

The information depends on the availability and accuracy of the domain's registration records.

### DNS Analysis

DNS analysis checks the following record types:

- A
- AAAA
- MX
- NS
- TXT

The application uses `dnspython` to retrieve available records.

A domain's DNS resolution status provides additional context but does not independently establish whether a website is safe or malicious.

Both WHOIS and DNS checks may fail or return incomplete information because of timeouts, missing records, or external server limitations.

The application does not require a third-party threat-intelligence API key for its current analysis workflow.

## 8. Installation and Setup

### Requirements

- Python 3
- pip
- Internet connection for WHOIS and DNS lookups

### Create a Virtual Environment

Windows PowerShell:

```powershell
python -m venv .venv
```

Install dependencies:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

The project includes trained model files, so retraining is not required just to launch the application.

## 9. Run the Application

From the project root:

```powershell
.\.venv\Scripts\python.exe app.py
```

Open the application in a browser:

```text
http://127.0.0.1:5000
```

Enter a URL and select **Scan** to view its analysis.

## 10. Model Training

To train a model using the prepared PhiUSIIL dataset:

```powershell
.\.venv\Scripts\python.exe train_model.py --csv data/processed/PhiUSIIL_Phishing_URL_Deduplicated.csv
```

Check the training script's available arguments before changing training parameters.

The training process should preserve domain separation between training and testing data and apply augmentation only to training data.

## 11. API Endpoints

### POST `/api/scan`

Performs the initial machine learning prediction.

**Request:**

```json
{
  "url": "https://example.com/login"
}
```

The response includes the URL, predicted label, phishing and legitimate probabilities, domain information, suspicious keywords, and extracted signals.

**Illustrative response structure:**

```json
{
  "url": "https://example.com/login",
  "label": "legitimate",
  "probability_legitimate": 97.33,
  "probability_phishing": 2.67,
  "domain": "example.com",
  "tld": "com",
  "matched_suspicious_words": ["login"],
  "signals": []
}
```

The numerical values above are illustrative and are not a live prediction.

### POST `/api/enrich`

Performs WHOIS and DNS analysis and calculates the holistic risk assessment.

**Request:**

```json
{
  "url": "https://example.com/login"
}
```

**Illustrative response structure:**

```json
{
  "url": "https://example.com/login",
  "whois": {
    "available": true,
    "registrar": "Example Registrar",
    "domain_age_days": 1000,
    "name_servers": []
  },
  "dns": {
    "available": true,
    "resolves": true,
    "records": {
      "A": [],
      "AAAA": [],
      "MX": [],
      "NS": [],
      "TXT": []
    }
  },
  "holistic": {
    "score": 8.4,
    "label": "legitimate",
    "confidence": 91.6,
    "breakdown": [],
    "overrides": [],
    "sources_used": ["ml", "whois", "dns"]
  }
}
```

This is an illustrative response structure. Actual fields and values depend on the application response and available external records.

## 12. Limitations

This project is a defensive URL-analysis prototype, not a guarantee of website safety.

Important limitations include:

- URL-based features cannot detect every threat hidden inside webpage content.
- A compromised legitimate domain may have a normal-looking URL.
- HTTPS does not guarantee that a website is trustworthy.
- WHOIS information may be private, incomplete, or unavailable.
- DNS records can change over time.
- Typosquatting rules may produce false positives.
- Dataset-based evaluation results may not represent performance on every real-world phishing campaign.
- The holistic scoring weights are heuristic design choices and require further empirical validation.

A legitimate prediction means that the model did not identify sufficient suspicious URL characteristics. It does not prove that a website is safe.

## 13. Future Improvements

Possible future development includes:

- Evaluation on newer and independently collected phishing URLs.
- More extensive false-positive and false-negative analysis.
- Calibration of model probabilities.
- Validation of holistic scoring weights.
- Additional domain reputation sources.
- Improved handling of previously unseen domains.
- Security testing and production deployment.
- More extensive usability and mobile-interface testing.

## 14. Project Purpose

The AI-Based Phishing Website Detection System demonstrates how machine learning, URL feature engineering, domain registration information, and DNS analysis can be combined in a web-based phishing detection application.

Its purpose is to provide users with additional information when assessing potentially fraudulent websites and to demonstrate a practical application of machine learning in cybersecurity.
