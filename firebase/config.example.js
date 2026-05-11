// Zkopíruj tento soubor jako config.js a doplň vlastní hodnoty z Firebase Console.
// Copy this file to config.js and fill in your own values from Firebase Console.

export const firebaseConfig = {
  apiKey: "YOUR_API_KEY",
  authDomain: "your-project-id.firebaseapp.com",
  projectId: "your-project-id",
  storageBucket: "your-project-id.firebasestorage.app",
  messagingSenderId: "YOUR_SENDER_ID",
  appId: "YOUR_APP_ID",
  measurementId: "YOUR_MEASUREMENT_ID",
};

// ntfy.sh topic pro Andon push notifikace — viz https://ntfy.sh
export const NTFY_TOPIC = "your-ntfy-topic";
