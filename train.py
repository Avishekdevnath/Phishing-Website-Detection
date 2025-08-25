import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix
from sklearn.preprocessing import StandardScaler
import joblib
import matplotlib.pyplot as plt
import seaborn as sns

def load_and_preprocess_data():
    """Load and preprocess the phishing dataset"""
    print("Loading dataset...")
    df = pd.read_csv("data/phishing.csv")
    
    print(f"Dataset shape: {df.shape}")
    print(f"Target distribution:\n{df['Result'].value_counts()}")
    
    # Check for missing values
    print(f"\nMissing values:\n{df.isnull().sum()}")
    
    # Separate features and target
    X = df.drop("Result", axis=1)
    y = df["Result"]
    
    # Convert target: -1 (legitimate) -> 0, 1 (phishing) -> 1
    y = (y == 1).astype(int)
    
    print(f"\nFeatures shape: {X.shape}")
    print(f"Target shape: {y.shape}")
    print(f"Updated target distribution:\n{y.value_counts()}")
    
    return X, y

def train_model(X, y):
    """Train the Random Forest model"""
    print("\nSplitting data...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    print(f"Training set shape: {X_train.shape}")
    print(f"Test set shape: {X_test.shape}")
    
    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    print("\nTraining Random Forest model...")
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        random_state=42,
        n_jobs=-1
    )
    
    model.fit(X_train_scaled, y_train)
    
    # Make predictions
    y_pred = model.predict(X_test_scaled)
    y_pred_proba = model.predict_proba(X_test_scaled)
    
    return model, scaler, X_test_scaled, y_test, y_pred, y_pred_proba

def evaluate_model(y_test, y_pred, y_pred_proba):
    """Evaluate the model performance"""
    print("\n" + "="*50)
    print("MODEL EVALUATION")
    print("="*50)
    
    # Accuracy
    accuracy = accuracy_score(y_test, y_pred)
    print(f"Accuracy: {accuracy:.4f}")
    
    # Classification report
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))
    
    # Confusion matrix
    cm = confusion_matrix(y_test, y_pred)
    print(f"\nConfusion Matrix:\n{cm}")
    
    # Feature importance
    return accuracy

def save_model_and_scaler(model, scaler, accuracy):
    """Save the trained model and scaler"""
    print("\nSaving model and scaler...")
    
    # Save model
    joblib.dump(model, "models/phishing_model.pkl")
    
    # Save scaler
    joblib.dump(scaler, "models/scaler.pkl")
    
    print(f"Model saved with accuracy: {accuracy:.4f}")
    print("Files saved:")
    print("- models/phishing_model.pkl")
    print("- models/scaler.pkl")

def main():
    """Main training pipeline"""
    print("🛑 PHISHING WEBSITE DETECTION - MODEL TRAINING")
    print("="*60)
    
    # Load and preprocess data
    X, y = load_and_preprocess_data()
    
    # Train model
    model, scaler, X_test, y_test, y_pred, y_pred_proba = train_model(X, y)
    
    # Evaluate model
    accuracy = evaluate_model(y_test, y_pred, y_pred_proba)
    
    # Save model and scaler
    save_model_and_scaler(model, scaler, accuracy)
    
    print("\n✅ Training completed successfully!")
    print("You can now run the Streamlit app with: streamlit run app.py")

if __name__ == "__main__":
    main()
