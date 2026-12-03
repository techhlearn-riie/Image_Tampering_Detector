import tensorflow as tf
from tensorflow.keras.preprocessing import image
import numpy as np

# Load model
print("Loading AI model...")
model = tf.keras.models.load_model("tampering_model.keras")
print("Model loaded successfully\n")

# Ask user for image path
img_path = input("Enter image path (example: CASIA2/Tp/yourimage.jpg): ")

# Load and preprocess image
img = image.load_img(img_path, target_size=(128,128))
img_array = image.img_to_array(img)
img_array = img_array / 255.0
img_array = np.expand_dims(img_array, axis=0)

# Predict
prediction = model.predict(img_array)

# Result
if prediction[0][0] > 0.5:
    print("\nAI Result: Tampered Image")
else:
    print("\nAI Result: Original Image")