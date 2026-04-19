"""
Module 3 — EDA: CBF Dataset Quality Analysis
=============================================
Run after module3_cbf_generator.py.
Produces plots in cbf_output/eda/ and prints a richness report.
"""

import warnings, pickle
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec
from matplotlib.patches import Patch
from pathlib import Path
from sklearn.decomposition import PCA
from sklearn.manifold import TSNE
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import cross_val_score

warnings.filterwarnings("ignore")

CBF_CSV   = ".module3/cbf_output/cbf_dataset.csv"
OUT_DIR   = Path(".module3/cbf_output/eda")
OUT_DIR.mkdir(parents=True, exist_ok=True)

LABEL_NAMES = {0:"normal", 1:"attack_scan", 2:"attack_cmdi",
               3:"attack_bruteforce", 4:"highload"}

# Color palette per class
PALETTE = {
    0: "#4CAF50",   # green  – normal
    1: "#FF9800",   # orange – scan
    2: "#F44336",   # red    – cmdi
    3: "#9C27B0",   # purple – bruteforce
    4: "#2196F3",   # blue   – highload
}

# ── LOAD ──────────────────────────────────────────────────────────────────────

def load():
    df = pd.read_csv(CBF_CSV)
    labels  = df["label"].values.astype(int)
    X       = df.drop(columns=["label"]).values.astype(float)
    feat_names = list(df.drop(columns=["label"]).columns)
    print(f"Loaded: {X.shape[0]} windows × {X.shape[1]} features | "
          f"{len(set(labels))} classes")
    return X, labels, feat_names, df


# ── PLOT 1: Class distribution ─────────────────────────────────────────────────

def plot_class_distribution(labels):
    fig, ax = plt.subplots(figsize=(7, 4), facecolor="#0f1117")
    ax.set_facecolor("#0f1117")
    unique, counts = np.unique(labels, return_counts=True)
    bars = ax.bar([LABEL_NAMES[u] for u in unique], counts,
                  color=[PALETTE[u] for u in unique], edgecolor="none", width=0.55)
    for bar, cnt in zip(bars, counts):
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.3,
                str(cnt), ha="center", va="bottom", color="white", fontsize=11, fontweight="bold")
    ax.set_title("Class Distribution", color="white", fontsize=14, pad=12)
    ax.tick_params(colors="white")
    ax.spines[:].set_visible(False)
    ax.set_ylabel("Windows", color="#aaa")
    ax.yaxis.label.set_color("#aaa")
    [t.set_color("white") for t in ax.get_xticklabels()]
    plt.tight_layout()
    plt.savefig(OUT_DIR / "1_class_distribution.png", dpi=130, bbox_inches="tight",
                facecolor="#0f1117")
    plt.close()
    print("  ✓ 1_class_distribution.png")


# ── PLOT 2: Key feature distributions per class ────────────────────────────────

def plot_key_features(df, labels):
    # Pick the most informative features for this project
    key_feats = [
        "net_ssh_ratio",           # bruteforce=high, others=low
        "net_low_port_ratio",      # bruteforce=high (targets service ports)
        "net_conns_per_src_ip",    # bruteforce=high (flood from few IPs)
        "net_dst_port_entropy",    # scan=high, bruteforce=low
        "cross_energy_per_packet", # attack_cmdi=very low, normal=high
        "res_virtual_energy_mw_mean",
        "net_packet_count",
        "net_rst_syn_ratio",       # failed connections — bruteforce signature
    ]
    key_feats = [f for f in key_feats if f in df.columns]

    fig, axes = plt.subplots(2, 4, figsize=(16, 7), facecolor="#0f1117")
    axes = axes.flatten()

    for ax, feat in zip(axes, key_feats):
        ax.set_facecolor("#1a1d27")
        data_by_class = [df[df["label"]==lbl][feat].values for lbl in sorted(LABEL_NAMES)]
        bp = ax.boxplot(data_by_class, patch_artist=True, notch=False,
                        medianprops=dict(color="white", linewidth=2),
                        whiskerprops=dict(color="#555"),
                        capprops=dict(color="#555"),
                        flierprops=dict(marker="o", markerfacecolor="#555",
                                       markersize=2, alpha=0.4))
        for patch, lbl in zip(bp["boxes"], sorted(LABEL_NAMES)):
            patch.set_facecolor(PALETTE[lbl])
            patch.set_alpha(0.8)

        short = feat.replace("res_","").replace("net_","").replace("_mean","").replace("_max","")
        ax.set_title(short, color="white", fontsize=9, pad=5)
        ax.set_xticks(range(1, len(LABEL_NAMES)+1))
        ax.set_xticklabels([n[:6] for n in LABEL_NAMES.values()],
                           color="white", fontsize=7, rotation=20)
        ax.tick_params(colors="white")
        ax.spines[:].set_color("#333")

    for ax in axes[len(key_feats):]:
        ax.set_visible(False)

    legend_patches = [Patch(facecolor=PALETTE[l], label=LABEL_NAMES[l])
                      for l in sorted(LABEL_NAMES)]
    fig.legend(handles=legend_patches, loc="lower center", ncol=5,
               facecolor="#0f1117", labelcolor="white", fontsize=9,
               framealpha=0, bbox_to_anchor=(0.5, -0.02))
    fig.suptitle("Key Feature Distributions per Class", color="white",
                 fontsize=14, y=1.01)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "2_key_feature_distributions.png", dpi=130,
                bbox_inches="tight", facecolor="#0f1117")
    plt.close()
    print("  ✓ 2_key_feature_distributions.png")


# ── PLOT 3: PCA 2D separability ────────────────────────────────────────────────

def plot_pca(X, labels):
    pca  = PCA(n_components=2, random_state=42)
    X2   = pca.fit_transform(X)
    var  = pca.explained_variance_ratio_

    fig, ax = plt.subplots(figsize=(7, 6), facecolor="#0f1117")
    ax.set_facecolor("#0f1117")
    for lbl in sorted(LABEL_NAMES):
        idx = labels == lbl
        ax.scatter(X2[idx, 0], X2[idx, 1], c=PALETTE[lbl],
                   label=LABEL_NAMES[lbl], s=35, alpha=0.75, edgecolors="none")
    ax.set_xlabel(f"PC1 ({var[0]:.1%} var)", color="#aaa", fontsize=10)
    ax.set_ylabel(f"PC2 ({var[1]:.1%} var)", color="#aaa", fontsize=10)
    ax.set_title("PCA — CBF Vector Separability", color="white", fontsize=13, pad=10)
    ax.legend(facecolor="#1a1d27", labelcolor="white", fontsize=9,
              edgecolor="#333", framealpha=0.8)
    ax.tick_params(colors="#666")
    ax.spines[:].set_color("#222")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "3_pca_separability.png", dpi=130,
                bbox_inches="tight", facecolor="#0f1117")
    plt.close()
    print(f"  ✓ 3_pca_separability.png  (PC1+PC2 explain {sum(var):.1%} variance)")
    return sum(var)


# ── PLOT 4: Feature block contribution ────────────────────────────────────────

def plot_block_variance(X, feat_names):
    tfidf_idx = [i for i,n in enumerate(feat_names) if n.startswith("tfidf_")]
    res_idx   = [i for i,n in enumerate(feat_names) if n.startswith("res_")]
    net_idx   = [i for i,n in enumerate(feat_names) if n.startswith("net_")]

    def mean_var(idx):
        return float(np.var(X[:, idx], axis=0).mean()) if idx else 0.0

    blocks = ["TF-IDF\n(syscalls)", "Resource\n(energy+cpu+mem)", "Network\n(flow stats)"]
    variances = [mean_var(tfidf_idx), mean_var(res_idx), mean_var(net_idx)]
    colors = ["#00BCD4", "#FF5722", "#8BC34A"]

    fig, ax = plt.subplots(figsize=(6, 4), facecolor="#0f1117")
    ax.set_facecolor("#0f1117")
    bars = ax.bar(blocks, variances, color=colors, edgecolor="none", width=0.5)
    for bar, v in zip(bars, variances):
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.0002,
                f"{v:.4f}", ha="center", va="bottom", color="white", fontsize=10)
    ax.set_title("Mean Feature Variance by Block\n(higher = more discriminative signal)",
                 color="white", fontsize=12, pad=10)
    ax.set_ylabel("Mean Variance", color="#aaa")
    ax.tick_params(colors="white")
    ax.spines[:].set_visible(False)
    [t.set_color("white") for t in ax.get_xticklabels()]
    plt.tight_layout()
    plt.savefig(OUT_DIR / "4_block_variance.png", dpi=130,
                bbox_inches="tight", facecolor="#0f1117")
    plt.close()
    print(f"  ✓ 4_block_variance.png")
    return dict(zip(["tfidf","resource","network"], variances))


# ── PLOT 5: Top-20 most discriminative features (RF importance) ────────────────

def plot_feature_importance(X, labels, feat_names):
    rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    rf.fit(X, labels)
    importances = rf.feature_importances_

    top20_idx  = np.argsort(importances)[::-1][:20]
    top20_imp  = importances[top20_idx]
    top20_names = [feat_names[i].replace("res_","").replace("tfidf_","↻ ")
                               .replace("net_","⇄ ").replace("_mean","")
                               .replace("_max","★") for i in top20_idx]

    # Colour by block
    def block_color(name):
        if "↻" in name: return "#00BCD4"
        if "⇄" in name: return "#8BC34A"
        return "#FF5722"

    colors = [block_color(n) for n in top20_names]

    fig, ax = plt.subplots(figsize=(9, 7), facecolor="#0f1117")
    ax.set_facecolor("#0f1117")
    y_pos = np.arange(len(top20_names))
    ax.barh(y_pos, top20_imp[::-1], color=colors[::-1], edgecolor="none", height=0.65)
    ax.set_yticks(y_pos)
    ax.set_yticklabels(top20_names[::-1], color="white", fontsize=9)
    ax.set_xlabel("Feature Importance (RF)", color="#aaa")
    ax.set_title("Top 20 Most Discriminative Features", color="white", fontsize=13, pad=10)
    ax.tick_params(colors="#666")
    ax.spines[:].set_visible(False)
    legend = [Patch(facecolor="#FF5722", label="Resource / Energy"),
              Patch(facecolor="#00BCD4", label="TF-IDF (syscall)"),
              Patch(facecolor="#8BC34A", label="Network")]
    ax.legend(handles=legend, facecolor="#1a1d27", labelcolor="white",
              fontsize=9, edgecolor="#333")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "5_feature_importance.png", dpi=130,
                bbox_inches="tight", facecolor="#0f1117")
    plt.close()
    print(f"  ✓ 5_feature_importance.png")

    # Cross-val score as a proxy for dataset richness
    cv_scores = cross_val_score(rf, X, labels, cv=3, scoring="f1_macro")
    return float(cv_scores.mean()), float(cv_scores.std()), importances, top20_idx, feat_names


# ── PLOT 6: Inter-class distance heatmap ──────────────────────────────────────

def plot_class_distance(X, labels):
    from scipy.spatial.distance import cdist
    centroids = np.array([X[labels==l].mean(axis=0) for l in sorted(LABEL_NAMES)])
    dist_mat  = cdist(centroids, centroids, metric="euclidean")
    names     = [LABEL_NAMES[l] for l in sorted(LABEL_NAMES)]

    fig, ax = plt.subplots(figsize=(6, 5), facecolor="#0f1117")
    ax.set_facecolor("#0f1117")
    im = ax.imshow(dist_mat, cmap="YlOrRd", aspect="auto")
    ax.set_xticks(range(len(names))); ax.set_yticks(range(len(names)))
    ax.set_xticklabels(names, color="white", rotation=35, ha="right", fontsize=9)
    ax.set_yticklabels(names, color="white", fontsize=9)
    for i in range(len(names)):
        for j in range(len(names)):
            ax.text(j, i, f"{dist_mat[i,j]:.1f}", ha="center", va="center",
                    color="black" if dist_mat[i,j] > dist_mat.max()*0.5 else "white",
                    fontsize=8)
    cbar = plt.colorbar(im, ax=ax)
    cbar.ax.yaxis.set_tick_params(color="white")
    plt.setp(cbar.ax.yaxis.get_ticklabels(), color="white")
    ax.set_title("Inter-class Euclidean Distance\n(centroid-to-centroid)",
                 color="white", fontsize=12, pad=10)
    ax.spines[:].set_color("#333")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "6_interclass_distance.png", dpi=130,
                bbox_inches="tight", facecolor="#0f1117")
    plt.close()
    print(f"  ✓ 6_interclass_distance.png")
    return dist_mat, names


# ── RICHNESS REPORT ───────────────────────────────────────────────────────────

def print_report(X, labels, feat_names, pca_var, block_vars,
                 cv_mean, cv_std, importances, top20_idx, dist_mat, class_names):
    n, d = X.shape
    nz   = (X != 0).mean()

    print("\n" + "═"*55)
    print("  DATASET RICHNESS REPORT")
    print("═"*55)
    print(f"  Windows      : {n}")
    print(f"  Features     : {d}")
    print(f"  Non-zero     : {nz:.1%}")
    print(f"  PCA var (2D) : {pca_var:.1%}  {'✓ good' if pca_var > 0.4 else '⚠ low — classes may overlap in 2D'}")
    print(f"\n  Block variance (higher = more useful signal):")
    for k, v in block_vars.items():
        bar = "█" * int(v / max(block_vars.values()) * 20)
        print(f"    {k:<12} {bar:<20} {v:.5f}")
    print(f"\n  3-fold CV F1 (Random Forest): {cv_mean:.3f} ± {cv_std:.3f}")
    if cv_mean >= 0.90:
        verdict = "✓ EXCELLENT — dataset is highly separable, Module 4 should perform well"
    elif cv_mean >= 0.75:
        verdict = "✓ GOOD — dataset is usable, minor class overlap expected"
    elif cv_mean >= 0.55:
        verdict = "⚠ MODERATE — consider more windows or additional features"
    else:
        verdict = "✗ WEAK — significant class overlap, review feature extraction"
    print(f"  Verdict: {verdict}")

    print(f"\n  Top-5 most discriminative features:")
    for rank, idx in enumerate(top20_idx[:5], 1):
        print(f"    {rank}. {feat_names[idx]:<45} {importances[idx]:.4f}")

    print(f"\n  Most separable class pair:")
    np.fill_diagonal(dist_mat, 0)
    i, j = np.unravel_index(dist_mat.argmax(), dist_mat.shape)
    print(f"    {class_names[i]}  ↔  {class_names[j]}  (dist={dist_mat[i,j]:.2f})")
    print(f"  Most similar class pair:")
    tmp = dist_mat.copy(); np.fill_diagonal(tmp, np.inf)
    i, j = np.unravel_index(tmp.argmin(), tmp.shape)
    print(f"    {class_names[i]}  ↔  {class_names[j]}  (dist={tmp[i,j]:.2f})")
    print("═"*55)
    print(f"  All plots saved to: {OUT_DIR}/")
    print("═"*55)


# ── MAIN ──────────────────────────────────────────────────────────────────────

def main():
    print("="*55)
    print("  MODULE 3 EDA — CBF Dataset Quality Analysis")
    print("="*55)

    X, labels, feat_names, df = load()

    print("\nGenerating plots ...")
    plot_class_distribution(labels)
    plot_key_features(df, labels)
    pca_var  = plot_pca(X, labels)
    bvars    = plot_block_variance(X, feat_names)
    cv_mean, cv_std, imps, top20, fnames = plot_feature_importance(X, labels, feat_names)
    dist_mat, cnames = plot_class_distance(X, labels)

    print_report(X, labels, feat_names, pca_var, bvars,
                 cv_mean, cv_std, imps, top20, dist_mat, cnames)

if __name__ == "__main__":
    main()
