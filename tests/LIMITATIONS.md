# Known Limitations (MVP Milestone)

This document outlines the current limitations of the AI-Powered XSS Validator as of the Minimum Viable Product (Phase C).

* **Supports Reflected XSS Only:** The current pipeline and validation engine are heavily optimized for Reflected Cross-Site Scripting.
* **Stored & DOM XSS:** Both Stored XSS (requires stateful multi-step validation) and DOM XSS (requires deep client-side execution tracking) are outside the current scope and are planned for future phases.
* **POST Execution Confirmation:** While supported, headless browser verification of POST requests is more limited than GET requests due to complex form submissions and CSRF tokens.
* **Juice Shop Target:** OWASP Juice Shop relies heavily on DOM-based and Stored XSS. Therefore, the Reflected XSS scanner currently yields 0 findings on this target, which is expected behavior for this scope.
* **Scoring Engine:** The current classification engine uses manually designed heuristics (an Expert System with weighted rules). 
* **Machine Learning:** Integrating a fully trained ML classifier (Random Forest/XGBoost) based on dataset generation is future work (Phase E).~