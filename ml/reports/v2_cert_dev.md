## r5.2 — đủ cải tiến
| mô hình | PR-AUC | ROC-AUC | alert/ngày | bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|
| v1 (V3 AE) [106 feature] | 0.0275 | 0.825 | 6.0 | 32/83 | 24/83 (KB1 15/21, KB2 2/26, KB3 7/7, KB4 0/29) | 29/83 (KB1 19/21, KB2 3/26, KB3 7/7, KB4 0/29) |
| v2 {"extra": true, "cusum": true, "zlong": true} [174 feature] | 0.1784 | 0.9086 | 10.2 | 58/83 | 48/83 (KB1 11/21, KB2 1/26, KB3 7/7, KB4 29/29) | 54/83 (KB1 16/21, KB2 2/26, KB3 7/7, KB4 29/29) |

v2 − v1: (0.1508, np.float64(0.1011), np.float64(0.2073)); v2 − baseline hoạt động: (0.1735, np.float64(0.1225), np.float64(0.2397))

## r4.2 — đủ cải tiến
| mô hình | PR-AUC | ROC-AUC | alert/ngày | bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|
| v1 (V3 AE) [106 feature] | 0.046 | 0.8615 | 2.1 | 27/52 | 27/52 (KB1 21/22, KB2 1/25, KB3 5/5) | 29/52 (KB1 21/22, KB2 3/25, KB3 5/5) |
| v2 {"extra": true, "cusum": true, "zlong": true} [174 feature] | 0.0371 | 0.8613 | 1.8 | 23/52 | 22/52 (KB1 17/22, KB2 0/25, KB3 5/5) | 29/52 (KB1 21/22, KB2 3/25, KB3 5/5) |

v2 − v1: (-0.009, np.float64(-0.0198), np.float64(-0.0018)); v2 − baseline hoạt động: (0.0302, np.float64(0.0167), np.float64(0.0549))

## r5.2 — chỉ extra
| mô hình | PR-AUC | ROC-AUC | alert/ngày | bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|
| v1 (V3 AE) [106 feature] | 0.0275 | 0.825 | 6.0 | 32/83 | 24/83 (KB1 15/21, KB2 2/26, KB3 7/7, KB4 0/29) | 29/83 (KB1 19/21, KB2 3/26, KB3 7/7, KB4 0/29) |
| v2 {"extra": true, "cusum": false, "zlong": false} [146 feature] | 0.0908 | 0.9063 | 7.7 | 60/83 | 51/83 (KB1 15/21, KB2 2/26, KB3 7/7, KB4 27/29) | 57/83 (KB1 19/21, KB2 3/26, KB3 7/7, KB4 28/29) |

v2 − v1: (0.0633, np.float64(0.0394), np.float64(0.0886)); v2 − baseline hoạt động: (0.0859, np.float64(0.0595), np.float64(0.1214))

## r5.2 — extra + cusum
| mô hình | PR-AUC | ROC-AUC | alert/ngày | bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|
| v1 (V3 AE) [106 feature] | 0.0275 | 0.825 | 6.0 | 32/83 | 24/83 (KB1 15/21, KB2 2/26, KB3 7/7, KB4 0/29) | 29/83 (KB1 19/21, KB2 3/26, KB3 7/7, KB4 0/29) |
| v2 {"extra": true, "cusum": true, "zlong": false} [160 feature] | 0.0991 | 0.9072 | 10.6 | 59/83 | 47/83 (KB1 12/21, KB2 1/26, KB3 7/7, KB4 27/29) | 53/83 (KB1 15/21, KB2 2/26, KB3 7/7, KB4 29/29) |

v2 − v1: (0.0716, np.float64(0.0451), np.float64(0.0982)); v2 − baseline hoạt động: (0.0942, np.float64(0.0663), np.float64(0.1278))

## r4.2 — chỉ extra
| mô hình | PR-AUC | ROC-AUC | alert/ngày | bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|
| v1 (V3 AE) [106 feature] | 0.046 | 0.8615 | 2.1 | 27/52 | 27/52 (KB1 21/22, KB2 1/25, KB3 5/5) | 29/52 (KB1 21/22, KB2 3/25, KB3 5/5) |
| v2 {"extra": true, "cusum": false, "zlong": false} [146 feature] | 0.0311 | 0.8516 | 1.6 | 19/52 | 21/52 (KB1 16/22, KB2 0/25, KB3 5/5) | 26/52 (KB1 20/22, KB2 1/25, KB3 5/5) |

v2 − v1: (-0.0149, np.float64(-0.0288), np.float64(-0.0071)); v2 − baseline hoạt động: (0.0242, np.float64(0.0132), np.float64(0.0463))

## r4.2 — extra + cusum
| mô hình | PR-AUC | ROC-AUC | alert/ngày | bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|
| v1 (V3 AE) [106 feature] | 0.046 | 0.8615 | 2.1 | 27/52 | 27/52 (KB1 21/22, KB2 1/25, KB3 5/5) | 29/52 (KB1 21/22, KB2 3/25, KB3 5/5) |
| v2 {"extra": true, "cusum": true, "zlong": false} [160 feature] | 0.0329 | 0.8552 | 2.0 | 24/52 | 22/52 (KB1 16/22, KB2 1/25, KB3 5/5) | 30/52 (KB1 22/22, KB2 3/25, KB3 5/5) |

v2 − v1: (-0.0132, np.float64(-0.0253), np.float64(-0.004)); v2 − baseline hoạt động: (0.026, np.float64(0.0136), np.float64(0.0508))

## r5.2 — extra gọn
| mô hình | PR-AUC | ROC-AUC | alert/ngày | bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|
| v1 (V3 AE) [106 feature] | 0.0275 | 0.825 | 6.0 | 32/83 | 24/83 (KB1 15/21, KB2 2/26, KB3 7/7, KB4 0/29) | 29/83 (KB1 19/21, KB2 3/26, KB3 7/7, KB4 0/29) |
| v2 {"extra": true, "cusum": false, "zlong": false, "extra_cols": ["n_file_other_pc", "n_email_ext_attach"]} [122 feature] | 0.0968 | 0.9058 | 7.3 | 61/83 | 49/83 (KB1 13/21, KB2 1/26, KB3 7/7, KB4 28/29) | 57/83 (KB1 19/21, KB2 3/26, KB3 7/7, KB4 28/29) |

v2 − v1: (0.0692, np.float64(0.0451), np.float64(0.0957)); v2 − baseline hoạt động: (0.0919, np.float64(0.0638), np.float64(0.1309))

## r5.2 — extra gọn + cusum
| mô hình | PR-AUC | ROC-AUC | alert/ngày | bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|
| v1 (V3 AE) [106 feature] | 0.0275 | 0.825 | 6.0 | 32/83 | 24/83 (KB1 15/21, KB2 2/26, KB3 7/7, KB4 0/29) | 29/83 (KB1 19/21, KB2 3/26, KB3 7/7, KB4 0/29) |
| v2 {"extra": true, "cusum": true, "zlong": false, "extra_cols": ["n_file_other_pc", "n_email_ext_attach"]} [133 feature] | 0.0851 | 0.9054 | 9.4 | 61/83 | 46/83 (KB1 12/21, KB2 1/26, KB3 7/7, KB4 26/29) | 51/83 (KB1 15/21, KB2 1/26, KB3 7/7, KB4 28/29) |

v2 − v1: (0.0576, np.float64(0.0368), np.float64(0.079)); v2 − baseline hoạt động: (0.0802, np.float64(0.0545), np.float64(0.1153))

## r4.2 — extra gọn
| mô hình | PR-AUC | ROC-AUC | alert/ngày | bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|
| v1 (V3 AE) [106 feature] | 0.046 | 0.8615 | 2.1 | 27/52 | 27/52 (KB1 21/22, KB2 1/25, KB3 5/5) | 29/52 (KB1 21/22, KB2 3/25, KB3 5/5) |
| v2 {"extra": true, "cusum": false, "zlong": false, "extra_cols": ["n_file_other_pc", "n_email_ext_attach"]} [122 feature] | 0.0375 | 0.856 | 1.6 | 22/52 | 22/52 (KB1 17/22, KB2 0/25, KB3 5/5) | 26/52 (KB1 21/22, KB2 0/25, KB3 5/5) |

v2 − v1: (-0.0085, np.float64(-0.0168), np.float64(-0.0031)); v2 − baseline hoạt động: (0.0306, np.float64(0.017), np.float64(0.0538))

## r4.2 — extra gọn + cusum
| mô hình | PR-AUC | ROC-AUC | alert/ngày | bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|
| v1 (V3 AE) [106 feature] | 0.046 | 0.8615 | 2.1 | 27/52 | 27/52 (KB1 21/22, KB2 1/25, KB3 5/5) | 29/52 (KB1 21/22, KB2 3/25, KB3 5/5) |
| v2 {"extra": true, "cusum": true, "zlong": false, "extra_cols": ["n_file_other_pc", "n_email_ext_attach"]} [133 feature] | 0.0402 | 0.8608 | 2.0 | 24/52 | 23/52 (KB1 18/22, KB2 0/25, KB3 5/5) | 28/52 (KB1 21/22, KB2 2/25, KB3 5/5) |

v2 − v1: (-0.0058, np.float64(-0.0148), np.float64(0.0004)); v2 − baseline hoạt động: (0.0333, np.float64(0.0185), np.float64(0.062))

