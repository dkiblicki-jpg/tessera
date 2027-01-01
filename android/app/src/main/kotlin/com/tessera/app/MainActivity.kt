package com.tessera.app

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.compose.viewModel
import com.tessera.core.storage.HardwareKeyUnavailableException
import kotlinx.coroutines.sync.Mutex

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        val application = application as TesseraApplication
        val dependencies = try {
            application.dependenciesResult.getOrThrow()
        } catch (_: AppConfigException) {
            setContent {
                TesseraTheme {
                    ServerEnrollmentScreen(
                        initial = application.serverConfigStore.load(),
                        onConnect = { config ->
                            application.serverConfigStore.save(config)
                            application.reloadDependencies()
                            recreate()
                        },
                    )
                }
            }
            return
        } catch (error: HardwareKeyUnavailableException) {
            setContent {
                TesseraTheme {
                    SetupErrorScreen(
                        title = getString(R.string.hardware_title),
                        body = getString(R.string.hardware_body),
                    )
                }
            }
            return
        } catch (error: Exception) {
            setContent {
                TesseraTheme {
                    SetupErrorScreen(
                        title = getString(R.string.setup_failed_title),
                        body = getString(R.string.setup_failed_body),
                    )
                }
            }
            return
        }

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1002)
        }

        setContent {
            val viewModel: AuthViewModel = viewModel(
                factory = AuthViewModelFactory(dependencies),
            )
            val activity = LocalContext.current as? Activity
            val passkeys = remember(activity) {
                activity?.let { CredentialManagerPasskeyProvider(it) }
            }
            SideEffect {
                if (passkeys != null) viewModel.setPasskeyProvider(passkeys)
            }
            LaunchedEffect(Unit) {
                viewModel.initialize()
            }
            val chatViewModel: ChatViewModel = viewModel(
                factory = ChatViewModelFactory(dependencies, application.chatMutex),
            )
            TesseraTheme {
                TesseraApp(viewModel, chatViewModel)
            }
        }
    }
}

private class AuthViewModelFactory(
    private val dependencies: AppDependencies,
) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        if (!modelClass.isAssignableFrom(AuthViewModel::class.java)) {
            throw IllegalArgumentException("Unknown ViewModel class")
        }
        return AuthViewModel(
            auth = dependencies.auth,
            credentials = dependencies.credentials,
            devices = dependencies.devices,
            preferences = dependencies.preferences,
            recoveryStore = dependencies.recoveryStore,
            push = dependencies.push,
        ) as T
    }
}

private class ChatViewModelFactory(
    private val dependencies: AppDependencies,
    private val chatMutex: Mutex,
) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        if (!modelClass.isAssignableFrom(ChatViewModel::class.java)) {
            throw IllegalArgumentException("Unknown ViewModel class")
        }
        return ChatViewModel(
            AndroidChatBackendFactory(
                authClient = dependencies.authClient,
                config = dependencies.config,
                devices = dependencies.devices,
                preferences = dependencies.preferences,
                operationMutex = chatMutex,
            ),
        ) as T
    }
}
