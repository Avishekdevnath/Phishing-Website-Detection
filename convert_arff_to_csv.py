import pandas as pd
import arff

# Read the ARFF file
with open('data/Training Dataset.arff', 'r') as f:
    arff_data = arff.load(f)

# Convert to DataFrame
df = pd.DataFrame(arff_data['data'], columns=[attr[0] for attr in arff_data['attributes']])

# Save as CSV
df.to_csv('data/phishing.csv', index=False)
print(f"Dataset converted successfully! Shape: {df.shape}")
print(f"Columns: {list(df.columns)}")
print(f"Target distribution:\n{df['Result'].value_counts()}")
