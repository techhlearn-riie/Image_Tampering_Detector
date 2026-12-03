import tensorflow as tf
from tensorflow.keras.preprocessing import image
import numpy as np
import tkinter as tk
from tkinter import filedialog
from PIL import Image, ImageTk

# 1. Model Load karein
try:
    model = tf.keras.models.load_model("tampering_model.keras")
except Exception as e:
    print(f"Model file nahi mili: {e}")

def select_image():
    file_path = filedialog.askopenfilename(
        filetypes=[("Image files", "*.jpg *.jpeg *.png")]
    )
    if file_path:
        # --- IMAGE DISPLAY LOGIC (Bada dikhane ke liye) ---
        img = Image.open(file_path)
        
        # Display size ko 350x350 kiya hai taaki UI mein bada dikhe
        # Image.LANCZOS quality achhi rakhta hai
        img_display = img.resize((350, 350), Image.Resampling.LANCZOS)
        img_tk = ImageTk.PhotoImage(img_display)

        # Panel update karein (image ab shrink nahi hogi)
        panel.config(image=img_tk)
        panel.image = img_tk 

        # Detection function call karein
        detect_image(file_path)

def detect_image(path):
    # Model ke liye image preprocess karein (128x128 target size)
    img = image.load_img(path, target_size=(128, 128))
    img_array = image.img_to_array(img)
    img_array = img_array / 255.0
    img_array = np.expand_dims(img_array, axis=0)

    # Prediction
    prediction = model.predict(img_array)
    score = prediction[0][0]

    # Result aur Confidence logic
    if score > 0.5:
        res_text = "Result: Tampered Image"
        res_color = "#d32f2f" # Red
        confidence = score * 100
    else:
        res_text = "Result: Original Image"
        res_color = "#388e3c" # Green
        confidence = (1 - score) * 100

    # Labels update karein
    result_label.config(text=res_text, fg=res_color)
    accuracy_label.config(text=f"Confidence Level: {confidence:.2f}%")

# --- GUI Setup ---
window = tk.Tk()
window.title("AI Tampering Detector - ETI Microproject")
window.geometry("500x650") # Window size thodi badi rakhi hai
window.configure(bg="#f5f5f5")

# Header
tk.Label(window, text="AI Image Tampering Detector", font=("Arial", 20, "bold"), bg="#f5f5f5").pack(pady=20)

# Button
btn = tk.Button(window, text="Select & Upload Image", command=select_image, 
               font=("Arial", 12, "bold"), bg="#2196F3", fg="white", padx=20, pady=10)
btn.pack(pady=10)

# Image display panel (Fixed size hatakar display achha kiya)
panel = tk.Label(window, bg="#e0e0e0", relief="groove", bd=2)
panel.pack(pady=15)

# Result Labels
result_label = tk.Label(window, text="Waiting for upload...", font=("Arial", 16, "bold"), bg="#f5f5f5")
result_label.pack(pady=5)

accuracy_label = tk.Label(window, text="", font=("Arial", 14, "italic"), fg="#555", bg="#f5f5f5")
accuracy_label.pack(pady=5)

window.mainloop()