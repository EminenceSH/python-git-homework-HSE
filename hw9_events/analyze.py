"""Load security events from JSON and plot distribution by signature."""

import argparse
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # Save charts without a graphical desktop session.
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

HERE = Path(__file__).resolve().parent


def signature_distribution(json_path: Path) -> pd.DataFrame:
    """Return event counts by the 'signature' field, highest first."""
    events = pd.read_json(json_path, orient="records", encoding="utf-8")
    if "signature" not in events.columns:
        raise ValueError("The JSON dataset does not contain a 'signature' field")
    if events.empty:
        raise ValueError("The JSON dataset has no events")

    events["signature"] = events["signature"].astype("string").str.strip()
    events = events.dropna(subset=["signature"])
    events = events[events["signature"] != ""]
    if events.empty:
        raise ValueError("There are no events with a nonempty 'signature' value")

    return (
        events["signature"]
        .value_counts()
        .rename_axis("signature")
        .reset_index(name="count")
    )


def plot_distribution(distribution: pd.DataFrame, output_path: Path) -> None:
    """Save a bar chart of event frequencies."""
    sns.set_theme(style="whitegrid")
    plt.rcParams["font.family"] = "DejaVu Sans"
    plt.rcParams["svg.fonttype"] = "none"
    fig, ax = plt.subplots(figsize=(10.5, 5.5))
    distribution.sort_values("count").plot.barh(
        x="signature", y="count", legend=False, ax=ax
    )
    for container in ax.containers:
        ax.bar_label(container, padding=4)
    ax.set_title("Распределение событий информационной безопасности по типам")
    ax.set_xlabel("Количество событий")
    ax.set_ylabel("Тип события (signature)")
    ax.set_xlim(0, int(distribution["count"].max()) * 1.17)
    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=HERE / "events.json")
    parser.add_argument("--output", type=Path, default=HERE / "results/event_distribution.svg")
    args = parser.parse_args()
    try:
        distribution = signature_distribution(args.input)
        plot_distribution(distribution, args.output)
    except (OSError, ValueError) as error:
        parser.exit(status=1, message=f"Cannot analyze events: {error}\n")

    print("Distribution of security events by signature:")
    print(distribution.to_string(index=False))
    print(f"Total events with a signature: {int(distribution['count'].sum())}")
    print(f"Chart saved: {args.output}")


if __name__ == "__main__":
    main()
