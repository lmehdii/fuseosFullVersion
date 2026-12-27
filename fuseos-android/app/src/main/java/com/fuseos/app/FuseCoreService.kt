onReady = { grp ->
                        FuseRuntime._state.update {
                            it.copy(statusText = "WFD GO ${grp.ssid} (${grp.freqMhz} MHz) ready · awaiting PC…")
                        }
                        enqueueCtrl(
                            JSONObject()
                                .put("kind", "wfd:ready")
                                .put("name", grp.ssid)
                                .put("mac", grp.ownerMac)
                                .put("ip", grp.ownerIp)
                                .put("pass", grp.passphrase)
                                .put("freqMhz", grp.freqMhz)
                                .put("udpPort", udpTransport.boundPort)
                        )
                    },
