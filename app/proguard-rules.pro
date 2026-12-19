-keep class com.infrascan.work.** { *; }

# JSch picks ciphers, key exchanges and signatures by class name at runtime.
-keep class com.jcraft.jsch.** { *; }
# Optional JSch integrations that are not on Android (Bouncy Castle, JNA, junixsocket, GSSAPI, loggers).
-dontwarn org.bouncycastle.**
-dontwarn org.newsclub.**
-dontwarn com.sun.jna.**
-dontwarn org.apache.logging.log4j.**
-dontwarn org.slf4j.**
-dontwarn org.ietf.jgss.**
-dontwarn javax.annotation.**
