import tensorflow as tf
from tensorflow.keras.preprocessing.image import ImageDataGenerator

# Load dataset
data = ImageDataGenerator(
    rescale=1./255,
    validation_split=0.2
)

train_data = data.flow_from_directory(
    "dataset",
    target_size=(128,128),
    batch_size=16,
    class_mode="binary",
    subset="training"
)

val_data = data.flow_from_directory(
    "dataset",
    target_size=(128,128),
    batch_size=16,
    class_mode="binary",
    subset="validation"
)

# Build CNN model
model = tf.keras.models.Sequential([
    tf.keras.layers.Conv2D(32,(3,3),activation="relu",input_shape=(128,128,3)),
    tf.keras.layers.MaxPooling2D(),

    tf.keras.layers.Conv2D(64,(3,3),activation="relu"),
    tf.keras.layers.MaxPooling2D(),

    tf.keras.layers.Flatten(),
    tf.keras.layers.Dense(64,activation="relu"),
    tf.keras.layers.Dense(1,activation="sigmoid")
])

# Compile model
model.compile(
    optimizer="adam",
    loss="binary_crossentropy",
    metrics=["accuracy"]
)

# Train model
history = model.fit(
    train_data,
    epochs=10,
    validation_data=val_data
)

# Print accuracy
train_acc = history.history['accuracy'][-1]
val_acc = history.history['val_accuracy'][-1]

print("\nModel Training Completed")
print("Training Accuracy:", round(train_acc*100,2), "%")
print("Validation Accuracy:", round(val_acc*100,2), "%")

# Save model
model.save("tampering_model.keras")