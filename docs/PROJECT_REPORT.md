# AI-Based Phishing Website Detection System

## Project Report

**A Flask-based web application that identifies potentially phishing URLs using a machine learning model, supported by WHOIS and DNS intelligence in a combined risk assessment.**

---

## Table of Contents

1. Project Overview
2. System Architecture
3. Technology Stack
4. Dataset
5. Feature Engineering
6. Machine Learning Model
7. Dataset Quality Checks and Artifacts
8. Typosquat and Brand-Impersonation Detection
9. Backend API
10. WHOIS and DNS Enrichment
11. Holistic Risk Scoring
12. Frontend and User Interface
13. Project Structure
14. Setup and Execution
15. Limitations and Future Work

---

## 1. Project Overview

The **AI-Based Phishing Website Detection System** is a web application designed to assess whether a submitted URL is potentially phishing or legitimate.

The system combines three main components:

1. **Machine learning classification:** A Random Forest classifier analyzes URL-based features and estimates the likelihood that a URL is phishing.
2. **Typosquat and brand-impersonation detection:** A rule-based component identifies suspicious domain patterns that may imitate recognized brands.
3. **WHOIS and DNS enrichment:** Additional domain-registration and DNS information provides supporting signals for risk assessment.

A holistic scoring component combines the available signals into an overall risk assessment.

The application is developed using Flask, Python, HTML, CSS, and JavaScript. The core machine learning prediction is performed locally using the trained model. WHOIS and DNS enrichment may require external network access.

The system is intended as a decision-support tool. Its classification and risk scores should not be treated as a guarantee that a website is safe or malicious.

---

## 2. System Architecture

The system follows a modular architecture in which the frontend communicates with the Flask backend through HTTP requests.

```text
                 USER / BROWSER
                       |
                       v
          HTML + CSS + JavaScript
                       |
                       v
                  Flask App
                    app.py
                       |
          +------------+------------+
          |                         |
          v                         v
      /api/scan                 /api/enrich
          |                         |
          v                         |
   URL Feature Extraction           |
   feature_extractor.py             |
          |                         |
          v                         |
   Random Forest Model              |
   model/phishing_model.pkl         |
          |                         |
          v                         |
    ML Prediction                   |
          |                         |
          +------------+------------+
                       |
                       v
             WHOIS and DNS Lookup
                enrichment.py
                       |
                       v
              Holistic Risk Score
                 holistic.py
                       |
                       v
                Frontend Results
```

### 2.1 Main Components

**Frontend**

The browser provides the URL input interface and displays the prediction, supporting signals, enrichment information, and overall risk assessment.

**Flask backend**

`app.py` manages incoming requests, validates input, invokes the machine learning prediction, and coordinates enrichment.

**Feature extraction**

`feature_extractor.py` converts a URL into the numerical features required by the trained model.

**Machine learning model**

The serialized Random Forest model in `model/phishing_model.pkl` generates the classification probabilities.

**Enrichment**

`enrichment.py` retrieves available WHOIS and DNS information.

**Holistic scoring**

`holistic.py` combines the available machine learning, WHOIS, and DNS signals using configurable weights.

### 2.2 Two-Stage Request Flow

The application separates the initial machine learning prediction from additional enrichment.

- `/api/scan` performs the URL-based machine learning prediction.
- `/api/enrich` retrieves supporting WHOIS and DNS information and calculates the holistic risk score.

This separation allows the initial prediction to be displayed without waiting for all external lookups to finish.

---

## 3. Technology Stack

| Layer                | Technology                    | Purpose                                           |
| -------------------- | ----------------------------- | ------------------------------------------------- |
| Backend              | Flask                         | HTTP server and API routing                       |
| Programming language | Python                        | Backend logic and machine learning                |
| Machine learning     | scikit-learn                  | Random Forest classification                      |
| Data handling        | pandas, NumPy                 | Dataset processing and numerical operations       |
| Model persistence    | joblib                        | Saving and loading the trained model              |
| Domain parsing       | tldextract                    | Domain and public-suffix extraction               |
| WHOIS lookup         | python-whois                  | Domain registration information                   |
| DNS lookup           | dnspython                     | DNS record resolution                             |
| Concurrency          | ThreadPoolExecutor            | Running independent enrichment tasks concurrently |
| Frontend markup      | HTML5                         | Web interface structure                           |
| Styling              | CSS3                          | Layout and visual design                          |
| Frontend behavior    | JavaScript                    | API requests and dynamic result rendering         |
| Dataset              | PhiUSIIL Phishing URL Dataset | Model development and evaluation                  |

The application does not require a database for its current scanning workflow. Scan history is maintained in the browser session rather than stored in a persistent database.

---

## 4. Dataset

### 4.1 PhiUSIIL Phishing URL Dataset

The project uses the **PhiUSIIL Phishing URL Dataset**, obtained from the UCI Machine Learning Repository.

Original dataset statistics:

| Property             |      Value |
| -------------------- | ---------: |
| Original records     |    235,795 |
| Original CSV columns |         56 |
| Legitimate records   |    134,850 |
| Phishing records     |    100,945 |
| Label 1              | Legitimate |
| Label 0              |   Phishing |

The dataset contains URL information and additional attributes. This project focuses on URL-derived features that can be calculated without downloading or rendering the destination webpage.

### 4.2 Dataset Cleaning

Duplicate URL records were identified and removed during preprocessing.

| Property                          |   Value |
| --------------------------------- | ------: |
| Original records                  | 235,795 |
| Duplicate URL records removed     |     425 |
| Cleaned unique URL records        | 235,370 |
| Legitimate records after cleaning | 134,850 |
| Phishing records after cleaning   | 100,520 |

The cleaned dataset contains no duplicate URLs and no missing URL or label values according to the preprocessing checks.

The resulting class distribution is approximately:

- Legitimate: 57.29%
- Phishing: 42.71%

### 4.3 Domain-Level Analysis

A domain-level examination of the cleaned data identified:

| Property                       |   Value |
| ------------------------------ | ------: |
| Total URL records              | 235,370 |
| Unique domains                 | 220,086 |
| Domains with multiple URLs     |   5,251 |
| Domains containing both labels |      54 |

The 54 mixed-label domains were not automatically relabeled. Their presence is important because URLs associated with the same domain may have different labels in the source dataset.

---

## 5. Feature Engineering

Feature extraction is implemented in `feature_extractor.py`.

The feature extractor converts URL strings into numerical attributes that can be processed by the machine learning model.

The project uses 32 URL-based features.

### 5.1 Feature Categories

| Category                | Features                                                                                                                                                                |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Length and structure    | `URLLength`, `DomainLength`, `TLDLength`, `PathLength`, `NoOfPathSegments`, `NoOfSubDomain`, `NoOfDots`                                                                 |
| Domain type             | `IsDomainIP`, `HasPort`                                                                                                                                                 |
| Protocol                | `IsHTTPS`                                                                                                                                                               |
| Character composition   | `NoOfLettersInURL`, `LetterRatioInURL`, `NoOfDegitsInURL`, `DegitRatioInURL`, `CharContinuationRate`                                                                    |
| Punctuation and symbols | `NoOfEqualsInURL`, `NoOfQMarkInURL`, `NoOfAmpersandInURL`, `NoOfDashInURL`, `NoOfUnderscoreInURL`, `NoOfOtherSpecialCharsInURL`, `SpacialCharRatioInURL`, `HasAtSymbol` |
| Obfuscation             | `HasObfuscation`, `NoOfObfuscatedChar`, `ObfuscationRatio`                                                                                                              |
| Suspicious words        | `HasSuspiciousWords`, `NoOfSuspiciousWords`                                                                                                                             |
| URL shorteners          | `IsShortenedURL`                                                                                                                                                        |
| Brand impersonation     | `IsBrandExactMatch`, `IsTyposquatSuspected`, `BrandEditDistance`                                                                                                        |

These features represent URL structure, domain characteristics, character patterns, suspicious terminology, and possible brand impersonation.

### 5.2 Domain Parsing

The project uses `tldextract` for domain parsing.

This library uses public-suffix information to distinguish the registered domain from subdomains and suffixes.

For example, a domain such as `hdfc.bank.in` requires correct handling of the multi-part suffix `bank.in`. Simple dot-based splitting may incorrectly identify the domain and suffix.

Correct parsing is important because domain information is also used by the brand-impersonation component.

### 5.3 Feature Validation

A sample of 1,000 URLs was used to validate feature extraction.

The validation confirmed that:

- All 32 expected features were produced.
- No extraction errors occurred in the tested sample.
- No invalid numerical values were found in that sample.

This was a sample-based validation, not a separate full-dataset verification of every extracted feature.

---

## 6. Machine Learning Model

### 6.1 Algorithm

The project uses the **Random Forest Classifier** from scikit-learn.

Random Forest is an ensemble learning algorithm that combines predictions from multiple decision trees. Its classification probabilities are used to estimate the likelihood of a URL belonging to each class.

### 6.2 Model Files

The project contains more than one model artifact:

- `model/phishing_model.pkl`: the model used by the application.
- `model/phishing_model_grouped_candidate.pkl`: a separately evaluated candidate model developed using domain-grouped splitting.

The distinction matters because the original model's complete training provenance is not independently established. Its recorded metrics should therefore not be presented as if they were produced by the later domain-grouped evaluation procedure.

### 6.3 Domain-Grouped Evaluation

A domain-aware evaluation was performed using `StratifiedGroupKFold`.

The purpose was to prevent URLs from the same domain from appearing in both training and testing partitions.

This reduces the risk that the evaluation benefits from the model seeing related domains during training.

The candidate model used the following reported Random Forest configuration:

```python
RandomForestClassifier(
    n_estimators=150,
    max_depth=14,
    min_samples_leaf=4,
    n_jobs=-1,
    random_state=42,
    class_weight="balanced_subsample"
)
```

Training-only augmentation was applied during the candidate training procedure. The held-out test domains were kept separate from the training domains.

### 6.4 Same-Test-Set Comparison

Both model artifacts were compared using the same domain-aware held-out test set.

The test set contained 47,074 URLs, with no domain overlap between training and testing data.

| Metric             | Original Model | Grouped Candidate |
| ------------------ | -------------: | ----------------: |
| Accuracy           |         97.83% |            97.74% |
| Balanced accuracy  |         97.48% |            97.38% |
| ROC-AUC            |        99.415% |           99.429% |
| Average Precision  |        99.548% |           99.543% |
| Phishing precision |         99.83% |            99.74% |
| Phishing recall    |         95.08% |            94.95% |
| Phishing F1-score  |         97.40% |            97.29% |

The results are close. The original model has slightly higher classification metrics in this comparison, while the grouped candidate has a marginally higher ROC-AUC.

These results do not establish that the original model is scientifically superior. Its training provenance is not fully known, whereas the grouped candidate has a documented domain-aware evaluation procedure.

### 6.5 HTTPS Feature Experiment

An additional experiment examined the effect of the `IsHTTPS` feature.

| Metric            | With HTTPS Feature | Without HTTPS Feature |
| ----------------- | -----------------: | --------------------: |
| Accuracy          |             97.74% |                84.59% |
| Balanced accuracy |             97.38% |                84.94% |
| ROC-AUC           |             99.43% |                91.60% |
| Average Precision |             99.54% |                92.96% |
| Phishing F1-score |             97.29% |                82.87% |

The experiment indicates that HTTPS status has substantial predictive influence in this dataset.

However, HTTPS only indicates that a connection uses encryption. It does not establish that a website is trustworthy. Legitimate and phishing websites can both use HTTPS.

The feature's importance must therefore be interpreted in the context of the dataset rather than as a universal security rule.

---

## 7. Dataset Quality Checks and Artifacts

Dataset collection patterns can create shortcuts that a machine learning model learns instead of generalizable phishing characteristics.

The project investigated URL patterns that could influence classification, including path presence, `www` prefixes, and domain parsing.

### 7.1 Path-Related Dataset Bias

The original dataset showed a strong relationship between legitimate labels and URLs without paths.

This can allow a model to associate the absence of a path with legitimate websites, even though legitimate websites commonly use paths.

Training-time augmentation was explored to reduce reliance on this pattern by introducing realistic path variations into legitimate training examples.

### 7.2 `www` Prefix Bias

The original dataset also showed a strong association between legitimate URLs and the `www` prefix.

Training-time augmentation was used in the candidate training procedure to introduce legitimate examples without that prefix.

### 7.3 Multi-Part Public Suffix Handling

Naive domain parsing can misinterpret multi-part suffixes.

The project uses `tldextract` to improve domain and suffix identification. This also reduces incorrect inputs to the brand-impersonation checks.

### 7.4 Evaluation Considerations

Dataset augmentation can reduce dependence on specific collection artifacts, but it does not guarantee that all dataset bias has been removed.

Domain-aware evaluation provides a stronger test of generalization to unseen domains. Further evaluation on independent, recently collected URLs is still needed.

---

## 8. Typosquat and Brand-Impersonation Detection

The project includes a rule-based component in `feature_extractor.py` to identify domain names that may imitate recognized brands.

This component supplements machine learning because some character substitutions and brand combinations may not be sufficiently represented in the training data.

### 8.1 Detection Approach

The component uses a curated list of approximately 50 frequently impersonated brand names.

It examines domain labels using techniques such as:

1. Character normalization, including common digit-to-letter substitutions.
2. Recognition of certain visually similar character combinations.
3. Splitting domain labels on hyphens.
4. Exact brand-name matching.
5. Bounded edit-distance comparison.

The component produces three features:

- `IsBrandExactMatch`
- `IsTyposquatSuspected`
- `BrandEditDistance`

### 8.2 Risk Adjustment

The application applies a rule-based risk adjustment when a suspected typosquat is detected and the domain is not recognized as the brand's exact domain.

This is a heuristic rather than a separately trained probability model. A rule match does not prove malicious intent, and false positives are possible.

The heuristic is intended to provide an additional warning signal for suspicious domain patterns.

---

## 9. Backend API

The Flask backend is implemented in `app.py`.

### 9.1 `GET /`

Renders the main application interface using the HTML template.

### 9.2 `POST /api/scan`

Performs the initial machine learning prediction.

**Example request:**

```json
{
  "url": "https://example.com/login"
}
```

The backend extracts the URL features, passes them to the trained model, and returns the prediction information.

The response includes the classification label, probability values, domain information, and relevant URL signals according to the application's response implementation.

### 9.3 `POST /api/enrich`

Retrieves supporting domain information through WHOIS and DNS lookups.

The enrichment functions are executed concurrently where possible. The available results are then passed to the holistic scoring component.

The endpoint can return an unavailable status for a source when the lookup fails or the information cannot be obtained.

### 9.4 `GET /healthz`

Provides a basic application health response.

The endpoint can be used to check whether the Flask application is responding.

---

## 10. WHOIS and DNS Enrichment

The enrichment logic is implemented in `enrichment.py`.

Both sources provide additional information that can support the machine learning result.

### 10.1 WHOIS Information

The application uses `python-whois` to retrieve available domain-registration information.

Depending on registry and registrar coverage, the returned information may include:

- Registrar
- Domain creation date
- Domain expiration date
- Last updated date
- Name servers
- Organization and country information

Domain age can be used as a supporting risk signal. A newly registered domain may deserve additional scrutiny, but domain age alone cannot establish whether a website is malicious.

WHOIS information may be unavailable, incomplete, or privacy-protected.

### 10.2 DNS Information

The application uses `dnspython` to query selected DNS record types:

- A
- AAAA
- MX
- NS
- TXT

The DNS component reports the records that can be retrieved and whether the domain resolves.

A domain that does not resolve may be inactive or temporarily unavailable. This is not sufficient evidence to classify it as phishing.

### 10.3 Failure Handling

WHOIS and DNS lookups are treated as independent enrichment sources.

If one source is unavailable, the application can still use the other available information and the machine learning prediction.

This helps prevent a failure in an external lookup from automatically preventing the core URL classification.

---

## 11. Holistic Risk Scoring

The scoring and aggregation logic is implemented in `holistic.py`.

The holistic component combines the machine learning prediction with available WHOIS and DNS information.

It is an aggregation layer; it does not retrain or modify the Random Forest model.

### 11.1 Base Weights

The current base weights are:

| Source           | Base Weight |
| ---------------- | ----------: |
| Machine learning |         75% |
| WHOIS            |         15% |
| DNS              |         10% |
| Total            |        100% |

### 11.2 Risk Signals

**Machine learning**

The model's phishing probability is used as the main risk signal.

**WHOIS**

Available registration information is evaluated using domain-related risk indicators, including domain age.

**DNS**

DNS information is used as a supporting signal based on the availability of relevant records and domain resolution.

### 11.3 Weight Normalization

Unavailable sources are excluded from the calculation.

The remaining available source weights are normalized so that the combined score is calculated using the information that is actually available.

For example, if WHOIS information is unavailable, the scoring component does not treat the missing WHOIS result as proof of safety or danger. The remaining available sources are used with adjusted weights.

### 11.4 Typosquat Adjustment

The holistic scoring component includes a risk adjustment for a suspected typosquat.

This adjustment can raise the overall risk score. It is a heuristic override and should not be interpreted as a statistically calibrated probability.

### 11.5 Interpretation

The resulting score is a combined risk indicator intended to help users interpret the available signals.

It is not a verified probability of malicious activity. Its reliability depends on the quality and availability of the underlying model prediction and enrichment data.

---

## 12. Frontend and User Interface

The frontend is built using HTML, CSS, and vanilla JavaScript.

### 12.1 HTML Structure

`templates/index.html` provides the main application layout and the elements used to display scan results.

### 12.2 CSS Styling

`static/style.css` contains the application's visual styling, layout rules, responsive behavior, and result presentation.

The interface uses a security-oriented visual theme to distinguish normal results, warnings, and potentially dangerous findings.

### 12.3 JavaScript Functionality

`static/app.js` manages the client-side interaction.

Its responsibilities include:

1. Reading the submitted URL.
2. Sending the initial scan request to the Flask backend.
3. Displaying the machine learning result.
4. Requesting WHOIS and DNS enrichment.
5. Displaying the holistic risk assessment.
6. Updating result components without requiring a full page reload.

The frontend communicates with the backend using JavaScript fetch requests.

---

## 13. Project Structure

The main project structure is:

```text
phishing-detector/
|
|-- app.py
|-- enrichment.py
|-- feature_extractor.py
|-- holistic.py
|-- train_model.py
|-- compare_https_feature.py
|-- compare_models_same_test.py
|-- requirements.txt
|-- README.md
|
|-- model/
|   |-- phishing_model.pkl
|   |-- phishing_model_grouped_candidate.pkl
|
|-- data/
|   |-- raw/
|   |   |-- phiusiil+phishing+url+dataset.zip
|   |   |-- extracted/
|   |       |-- PhiUSIIL_Phishing_URL_Dataset.csv
|   |
|   |-- processed/
|       |-- PhiUSIIL_Phishing_URL_Deduplicated.csv
|
|-- reports/
|   |-- model_evaluation_grouped.json
|   |-- https_feature_comparison.json
|   |-- model_same_test_comparison.json
|
|-- templates/
|   |-- index.html
|
|-- static/
|   |-- app.js
|   |-- style.css
|
|-- docs/
    |-- PROJECT_REPORT.md
```

The structure above lists the main project files and artifacts. Additional notebooks or supporting files may also exist in the repository.

---

## 14. Setup and Execution

### 14.1 Environment Setup

Create a virtual environment:

```bash
python -m venv .venv
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

### 14.2 Run the Application

From the project root directory:

```bash
python app.py
```

Open the local address configured by the Flask application in a web browser. The current application is designed for local execution.

### 14.3 Model Training

The project includes a training script:

```bash
python train_model.py
```

The exact dataset argument and available command-line options should be checked against the current `train_model.py` implementation before running the training process.

### 14.4 Runtime Requirements

The core machine learning prediction uses the local model and does not require WHOIS or DNS lookups to complete.

WHOIS and DNS enrichment require network access and may return unavailable results depending on external service availability and domain coverage.

---

## 15. Limitations and Future Work

### 15.1 URL-Based Feature Limitations

The machine learning model primarily examines URL-derived features. It does not independently inspect the full content or behavior of the destination webpage.

Consequently, a phishing page hosted on a compromised legitimate domain may not be detected through URL characteristics alone.

### 15.2 Brand List Coverage

The brand-impersonation component uses a curated list of approximately 50 brand names.

Impersonation attempts involving brands outside this list may not trigger the dedicated heuristic.

### 15.3 Dataset Generalization

The model's results depend on the quality, coverage, and collection patterns of the PhiUSIIL dataset.

Domain-aware evaluation reduces one important form of train/test leakage, but evaluation on independent datasets and newly collected URLs is still required to establish broader real-world performance.

### 15.4 HTTPS Interpretation

HTTPS is an important URL feature in the evaluated dataset, but encryption does not establish website legitimacy.

The system must not treat HTTPS presence as proof that a website is safe.

### 15.5 WHOIS Limitations

WHOIS data may be incomplete, privacy-protected, or unavailable for certain domains and registries.

Domain age is only a supporting signal and should not be used as a standalone classification rule.

### 15.6 DNS Limitations

DNS records can change, and resolution results may depend on resolver availability and network conditions.

A successful DNS resolution does not prove that a website is legitimate.

### 15.7 Holistic Score Calibration

The holistic scoring weights are currently predefined rather than learned from a dedicated dataset containing ground-truth holistic outcomes.

Therefore, the combined score is a heuristic risk indicator, not a calibrated probability.

### 15.8 No Persistent Scan Database

The current application does not use a persistent database for user accounts or scan history.

A future version could introduce secure storage and user-controlled scan history.

### 15.9 Future Improvements

Potential future improvements include:

- Evaluating the system on independent and more recent phishing datasets.
- Testing against a broader collection of legitimate and phishing domains.
- Measuring false-positive and false-negative rates under realistic conditions.
- Expanding and systematically evaluating brand-impersonation detection.
- Calibrating risk scores using labeled validation data.
- Improving explainability by presenting the most influential URL signals.
- Adding a persistent database for optional scan history.
- Improving deployment, monitoring, and application security.

---

## Conclusion

The AI-Based Phishing Website Detection System demonstrates how machine learning, URL feature engineering, domain analysis, and external domain information can be combined in a web-based phishing-risk assessment application.

The project includes a Random Forest classifier, a dedicated brand-impersonation heuristic, WHOIS and DNS enrichment, and a holistic scoring component.

Its evaluation work also highlights the importance of dataset quality, domain-aware testing, and careful interpretation of model performance.

The application is a prototype decision-support system. Its results can help identify suspicious URLs, but they should not replace browser security controls, trusted threat-intelligence services, or independent verification of a website.
