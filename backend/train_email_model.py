
from email_module import (
    train_and_select_email_model,
    DATASET_PATH,
)

if __name__ == "__main__":
    print("=" * 60)
    print("SENTINEL AI - EMAIL MODEL TRAINING")
    print("=" * 60)

    print(f"\nDataset: {DATASET_PATH}")

    metrics = train_and_select_email_model()

    print("\nTRAINING COMPLETED")
    print("-" * 60)

    print("Selected Model:", metrics["selected_model"])
    print("Selection Metric:", metrics["selection_metric"])
    print("Dataset Rows:", metrics["dataset_rows"])
    print("Training Rows:", metrics["train_rows"])
    print("Holdout Rows:", metrics["holdout_rows"])

    print("\nMODEL COMPARISON")
    print("-" * 60)

    for model in metrics["model_comparison"]:
        print(
            f"{model['model']:<35}"
            f"CV Macro-F1: {model['cv_macro_f1_mean']}"
        )

    print("\nSaved model:", "backend/models/email_aiml_model.joblib")
    print("Saved metrics:", "backend/models/email_model_comparison.json")
