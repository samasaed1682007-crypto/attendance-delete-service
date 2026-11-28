
import express from "express";
import cors from "cors";
import admin from "firebase-admin";

const app = express();

app.use(cors({
  origin: [
    "https://smart-attendance-system-e6522.web.app",
    "https://smart-attendance-system-e6522.firebaseapp.com"
  ]
}));

app.use(express.json());

const serviceAccount = JSON.parse(
  process.env.FIREBASE_SERVICE_ACCOUNT
);

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount)
});

const db = admin.firestore();
const auth = admin.auth();

app.get("/", (req, res) => {
  res.send("Attendance Delete Service is running");
});

app.post("/delete-user", async (req, res) => {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ")
      ? header.substring(7)
      : "";

    if (!token) {
      return res.status(401).json({
        success: false,
        message: "Authentication required"
      });
    }

    const decoded = await auth.verifyIdToken(token);
    const adminRef = db.collection("users").doc(decoded.uid);
    const adminDoc = await adminRef.get();

    if (!adminDoc.exists || adminDoc.data().role !== "admin") {
      return res.status(403).json({
        success: false,
        message: "Admin access required"
      });
    }

    const { uid } = req.body || {};

    if (
      typeof uid !== "string" ||
      !uid.trim() ||
      uid === decoded.uid
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid target user"
      });
    }

    const targetRef = db.collection("users").doc(uid);
    const targetDoc = await targetRef.get();

    if (!targetDoc.exists) {
      return res.status(404).json({
        success: false,
        message: "User profile not found"
      });
    }

    const role = targetDoc.data().role;

    if (!["student", "doctor"].includes(role)) {
      return res.status(403).json({
        success: false,
        message: "This account cannot be deleted here"
      });
    }

    await auth.deleteUser(uid);
    await targetRef.delete();

    return res.json({
      success: true,
      message: "User deleted successfully"
    });

  } catch (error) {
    console.error("Delete error:", error);

    return res.status(500).json({
      success: false,
      message: "Could not delete user"
    });
  }
});

const PORT = process.env.PORT || 10000;

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
