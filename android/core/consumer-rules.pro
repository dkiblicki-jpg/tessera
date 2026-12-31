# Keep libsignal JNI bridge classes and callbacks used from native code.
-keep class org.signal.libsignal.** { *; }
-keep class net.zetetic.database.sqlcipher.** { *; }
