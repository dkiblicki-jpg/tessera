package com.tessera.app

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

@Composable
fun ServerEnrollmentScreen(
    initial: ServerConfig?,
    onConnect: (ServerConfig) -> Unit,
) {
    var baseUrl by rememberSaveable { mutableStateOf(initial?.baseUrl ?: "") }
    var orgName by rememberSaveable { mutableStateOf(initial?.orgName ?: "") }
    var pin1 by rememberSaveable { mutableStateOf(initial?.pins?.getOrNull(0) ?: "") }
    var pin2 by rememberSaveable { mutableStateOf(initial?.pins?.getOrNull(1) ?: "") }
    var error by rememberSaveable { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("Connect to your organization", style = MaterialTheme.typography.headlineSmall)
        Text("Enter the HTTPS address and the two SPKI pins supplied by your organization administrator.")
        OutlinedTextField(
            value = baseUrl,
            onValueChange = { baseUrl = it },
            label = { Text("Server URL (https://...)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = orgName,
            onValueChange = { orgName = it },
            label = { Text("Organization name (optional)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = pin1,
            onValueChange = { pin1 = it },
            label = { Text("TLS pin 1 (sha256/...)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = pin2,
            onValueChange = { pin2 = it },
            label = { Text("TLS pin 2 (sha256/...)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        Button(
            onClick = {
                try {
                    onConnect(
                        ServerConfigValidator.normalize(
                            baseUrl,
                            listOf(pin1, pin2),
                            orgName,
                        ),
                    )
                } catch (failure: AppConfigException) {
                    error = failure.message
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Connect")
        }
        Text(
            "Registration requires a one-time invite code from the organization's admin UI. Push and SMS are not enabled in this pilot.",
            style = MaterialTheme.typography.bodySmall,
        )
    }
}
