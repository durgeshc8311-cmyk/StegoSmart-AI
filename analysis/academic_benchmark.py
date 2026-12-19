"""
StegoSmart AI - Academic Steganalysis Benchmark & XAI Reference Data
Extracted from: 'LSB Image Steganography: Steganalysis with Machine Learning and Explainable AI'
Presents Table VI (11 Features), Table VII (13 Classifiers Benchmark), Table VIII (Feature Ablation),
and Section X (TreeSHAP, Permutation, LIME, Deletion Curves).
"""

from typing import List, Dict, Any

# TABLE VII: 13-Classifier Comparison with Leave-One-Image-Out Validation (1,080 samples)
CLASSIFIER_BENCHMARK_13: List[Dict[str, Any]] = [
    {
        "rank": 1,
        "name": "Random Forest",
        "category": "Ensemble (Bagging)",
        "accuracy": 0.735,
        "precision": 0.763,
        "recall": 0.863,
        "specificity": 0.607,
        "f1": 0.782,
        "f1_sd": 0.094,
        "auc_fold_mean": 0.844,
        "auc_sd": 0.119,
        "auc_pooled": 0.778,
        "train_time_s": 0.58,
        "pred_time_ms": 0.487,
        "is_reference": True
    },
    {
        "rank": 2,
        "name": "Extra Trees",
        "category": "Ensemble (Randomized)",
        "accuracy": 0.690,
        "precision": 0.722,
        "recall": 0.850,
        "specificity": 0.530,
        "f1": 0.747,
        "f1_sd": 0.092,
        "auc_fold_mean": 0.825,
        "auc_sd": 0.132,
        "auc_pooled": 0.760,
        "train_time_s": 0.44,
        "pred_time_ms": 0.556,
        "is_reference": False
    },
    {
        "rank": 3,
        "name": "LightGBM",
        "category": "Gradient Boosting",
        "accuracy": 0.701,
        "precision": 0.740,
        "recall": 0.806,
        "specificity": 0.596,
        "f1": 0.720,
        "f1_sd": 0.143,
        "auc_fold_mean": 0.841,
        "auc_sd": 0.094,
        "auc_pooled": 0.785,
        "train_time_s": 0.21,
        "pred_time_ms": 0.023,
        "is_reference": False
    },
    {
        "rank": 4,
        "name": "XGBoost",
        "category": "Gradient Boosting",
        "accuracy": 0.697,
        "precision": 0.743,
        "recall": 0.800,
        "specificity": 0.594,
        "f1": 0.717,
        "f1_sd": 0.138,
        "auc_fold_mean": 0.825,
        "auc_sd": 0.121,
        "auc_pooled": 0.755,
        "train_time_s": 0.15,
        "pred_time_ms": 0.011,
        "is_reference": False
    },
    {
        "rank": 5,
        "name": "Gradient Boosting",
        "category": "Gradient Boosting",
        "accuracy": 0.703,
        "precision": 0.754,
        "recall": 0.769,
        "specificity": 0.637,
        "f1": 0.715,
        "f1_sd": 0.155,
        "auc_fold_mean": 0.836,
        "auc_sd": 0.111,
        "auc_pooled": 0.762,
        "train_time_s": 0.31,
        "pred_time_ms": 0.005,
        "is_reference": False
    },
    {
        "rank": 6,
        "name": "Decision Tree (CART)",
        "category": "Tree-based",
        "accuracy": 0.644,
        "precision": 0.621,
        "recall": 0.861,
        "specificity": 0.426,
        "f1": 0.712,
        "f1_sd": 0.090,
        "auc_fold_mean": 0.644,
        "auc_sd": 0.130,
        "auc_pooled": 0.644,
        "train_time_s": 0.01,
        "pred_time_ms": 0.002,
        "is_reference": False
    },
    {
        "rank": 7,
        "name": "AdaBoost",
        "category": "Boosting",
        "accuracy": 0.711,
        "precision": 0.800,
        "recall": 0.735,
        "specificity": 0.687,
        "f1": 0.695,
        "f1_sd": 0.190,
        "auc_fold_mean": 0.845,
        "auc_sd": 0.118,
        "auc_pooled": 0.799,
        "train_time_s": 0.49,
        "pred_time_ms": 0.202,
        "is_reference": False
    },
    {
        "rank": 8,
        "name": "Naive Bayes",
        "category": "Probabilistic",
        "accuracy": 0.606,
        "precision": 0.624,
        "recall": 0.880,
        "specificity": 0.333,
        "f1": 0.693,
        "f1_sd": 0.068,
        "auc_fold_mean": 0.817,
        "auc_sd": 0.130,
        "auc_pooled": 0.656,
        "train_time_s": 0.001,
        "pred_time_ms": 0.003,
        "is_reference": False
    },
    {
        "rank": 9,
        "name": "Logistic Regression",
        "category": "Linear Model",
        "accuracy": 0.694,
        "precision": 0.764,
        "recall": 0.748,
        "specificity": 0.639,
        "f1": 0.677,
        "f1_sd": 0.245,
        "auc_fold_mean": 0.804,
        "auc_sd": 0.146,
        "auc_pooled": 0.794,
        "train_time_s": 0.01,
        "pred_time_ms": 0.004,
        "is_reference": False
    },
    {
        "rank": 10,
        "name": "MLP (Neural Network)",
        "category": "Deep Learning",
        "accuracy": 0.671,
        "precision": 0.757,
        "recall": 0.728,
        "specificity": 0.615,
        "f1": 0.646,
        "f1_sd": 0.237,
        "auc_fold_mean": 0.731,
        "auc_sd": 0.236,
        "auc_pooled": 0.729,
        "train_time_s": 1.31,
        "pred_time_ms": 0.005,
        "is_reference": False
    },
    {
        "rank": 11,
        "name": "k-NN (k=5)",
        "category": "Instance-based",
        "accuracy": 0.629,
        "precision": 0.665,
        "recall": 0.704,
        "specificity": 0.554,
        "f1": 0.629,
        "f1_sd": 0.232,
        "auc_fold_mean": 0.630,
        "auc_sd": 0.205,
        "auc_pooled": 0.625,
        "train_time_s": 0.001,
        "pred_time_ms": 0.016,
        "is_reference": False
    },
    {
        "rank": 12,
        "name": "SVM (RBF Kernel)",
        "category": "Kernel Machine",
        "accuracy": 0.669,
        "precision": 0.688,
        "recall": 0.650,
        "specificity": 0.687,
        "f1": 0.626,
        "f1_sd": 0.249,
        "auc_fold_mean": 0.766,
        "auc_sd": 0.168,
        "auc_pooled": 0.725,
        "train_time_s": 0.09,
        "pred_time_ms": 0.029,
        "is_reference": False
    },
    {
        "rank": 13,
        "name": "Linear Discriminant (LDA)",
        "category": "Linear Model",
        "accuracy": 0.619,
        "precision": 0.608,
        "recall": 0.689,
        "specificity": 0.548,
        "f1": 0.585,
        "f1_sd": 0.261,
        "auc_fold_mean": 0.780,
        "auc_sd": 0.159,
        "auc_pooled": 0.716,
        "train_time_s": 0.002,
        "pred_time_ms": 0.004,
        "is_reference": False
    }
]

# TABLE VI: 11 Steganalysis Features Used in the Classifier Study
STEGANALYSIS_FEATURES_11: List[Dict[str, Any]] = [
    {
        "name": "LSB autocorr. (top quarter)",
        "symbol": "AC_top",
        "definition": "Horizontal LSB autocorrelation over the first quarter of raster rows (where sequential embedding writes first).",
        "shap_importance": 0.140,
        "shap_pct": 28.5,
        "category": "Spatial Raster Scan"
    },
    {
        "name": "Chi-square log10 p",
        "symbol": "ChiSq_logP",
        "definition": "Mean over channels of log10 of the p-value of chi-square test on Pairs of Values (PoVs).",
        "shap_importance": 0.128,
        "shap_pct": 24.5,
        "category": "Statistical Histogram"
    },
    {
        "name": "LSB autocorr. (horiz.)",
        "symbol": "AC_horiz",
        "definition": "Fraction of horizontally adjacent pixel pairs with equal LSB across the entire image plane.",
        "shap_importance": 0.052,
        "shap_pct": 10.2,
        "category": "Spatial Bitplane"
    },
    {
        "name": "LSB autocorr. (vert.)",
        "symbol": "AC_vert",
        "definition": "Fraction of vertically adjacent pixel pairs with equal LSB across the entire image plane.",
        "shap_importance": 0.048,
        "shap_pct": 9.4,
        "category": "Spatial Bitplane"
    },
    {
        "name": "LSB autocorr. (bottom quarter)",
        "symbol": "AC_bottom",
        "definition": "Horizontal LSB autocorrelation over the final quarter of raster rows (untouched at low/medium payload rates).",
        "shap_importance": 0.038,
        "shap_pct": 7.4,
        "category": "Spatial Raster Scan"
    },
    {
        "name": "Histogram anomaly",
        "symbol": "Hist_Anom",
        "definition": "Mean over channels and PoV pairs (2m, 2m+1) of |h_2m - h_{2m+1}| / (h_2m + h_{2m+1}).",
        "shap_importance": 0.031,
        "shap_pct": 6.1,
        "category": "Histogram Shape"
    },
    {
        "name": "RS Steganalysis",
        "symbol": "RS_alpha",
        "definition": "Estimated message embedding ratio derived from Regular and Singular pixel group shifts under dual masks.",
        "shap_importance": 0.026,
        "shap_pct": 5.1,
        "category": "Group Forensics"
    },
    {
        "name": "LSB-0 Share (%)",
        "symbol": "LSB0_pct",
        "definition": "Percentage of zero values in the LSB plane across all color channels (expected ~50% in natural images).",
        "shap_importance": 0.018,
        "shap_pct": 3.5,
        "category": "Bitplane Count"
    },
    {
        "name": "LSB Entropy",
        "symbol": "LSB_H",
        "definition": "Binary Shannon entropy of the least significant bit plane (-p0*log2(p0) - p1*log2(p1)).",
        "shap_importance": 0.015,
        "shap_pct": 2.9,
        "category": "Bitplane Information"
    },
    {
        "name": "Spatial Correlation",
        "symbol": "Corr_2D",
        "definition": "Pearson spatial autocorrelation coefficient between neighboring pixel intensity matrices.",
        "shap_importance": 0.011,
        "shap_pct": 2.1,
        "category": "Spatial Continuity"
    },
    {
        "name": "Local Texture Variance",
        "symbol": "Lap_Var",
        "definition": "Mean variance of 3x3 sliding pixel neighborhoods indicating high-frequency edge density.",
        "shap_importance": 0.007,
        "shap_pct": 1.4,
        "category": "Texture"
    }
]

# TABLE VIII: Feature-Subset Ablation Study (Leave-One-Image-Out; ROC AUC / F1)
FEATURE_ABLATION_DATA = [
    {
        "subset": "Tool-like (3 features)",
        "description": "LSB-0 share, LSB entropy, Histogram anomaly",
        "rf_auc": 0.496,
        "rf_f1": 0.535,
        "xgb_auc": 0.525,
        "xgb_f1": 0.556,
        "logreg_auc": 0.624,
        "logreg_f1": 0.490
    },
    {
        "subset": "Tool-like + Chi-square (4 features)",
        "description": "Tool-like + Chi-square log10 p",
        "rf_auc": 0.673,
        "rf_f1": 0.604,
        "xgb_auc": 0.703,
        "xgb_f1": 0.624,
        "logreg_auc": 0.759,
        "logreg_f1": 0.613
    },
    {
        "subset": "All except tool-like (8 features)",
        "description": "Autocorrelations, Chi-square, RS, Spatial correlation, Texture",
        "rf_auc": 0.845,
        "rf_f1": 0.774,
        "xgb_auc": 0.837,
        "xgb_f1": 0.736,
        "logreg_auc": 0.815,
        "logreg_f1": 0.740
    },
    {
        "subset": "All (11 features)",
        "description": "Complete 11-feature feature space",
        "rf_auc": 0.844,
        "rf_f1": 0.782,
        "xgb_auc": 0.825,
        "xgb_f1": 0.717,
        "logreg_auc": 0.804,
        "logreg_f1": 0.677
    }
]
