import os
import random
import shutil

# Source folders
original_path = "CASIA2/Au"
tampered_path = "CASIA2/Tp"

# Destination folders
dataset_original = "dataset/original"
dataset_tampered = "dataset/tampered"

os.makedirs(dataset_original, exist_ok=True)
os.makedirs(dataset_tampered, exist_ok=True)

# Select random images
original_images = random.sample(os.listdir(original_path), 60)
tampered_images = random.sample(os.listdir(tampered_path), 60)

# Copy original images
for img in original_images:
    shutil.copy(os.path.join(original_path, img), dataset_original)

# Copy tampered images
for img in tampered_images:
    shutil.copy(os.path.join(tampered_path, img), dataset_tampered)

print("Dataset created successfully (120 images).")