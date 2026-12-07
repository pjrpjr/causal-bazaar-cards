"""Isolated unit tests for multi_tsa_rfc3161_failover_molecule (L1_meta_routed, PD-003)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

_FIXTURE_DIGEST = "c4eaef52de3fe0613212016f268364070605b1fa20b5845c02d0e96c9fbf7177"
_DIGICERT_TSR_B64 = (
    "MIIXczADAgEAMIIXagYJKoZIhvcNAQcCoIIXWzCCF1cCAQMxDzANBglghkgBZQMEAgEFADCBggYL"
    "KoZIhvcNAQkQAQSgcwRxMG8CAQEGCWCGSAGG/WwHATAxMA0GCWCGSAFlAwQCAQUABCDE6u9S3j/g"
    "YTISAW8mg2QHBgWx+iC1hFwC0Olsn79xdwIRAMwkhaiw29EYXG6NZlnAC9YYDzIwMjYxMjA3MTU1"
    "ODU4WgIIaljVnBxYZ2igghM6MIIG7TCCBNWgAwIBAgIQCE/cM09+RU7bww+P+ZIYNTANBgkqhkiG"
    "9w0BAQsFADBpMQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMT"
    "OERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0Ex"
    "MB4XDTI2MDgwNTAwMDAwMFoXDTM3MTEwNDIzNTk1OVowYzELMAkGA1UEBhMCVVMxFzAVBgNVBAoT"
    "DkRpZ2lDZXJ0LCBJbmMuMTswOQYDVQQDEzJEaWdpQ2VydCBTSEEyNTYgUlNBNDA5NiBUaW1lc3Rh"
    "bXAgUmVzcG9uZGVyIDIwMjYgMTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALZ7pvLJ"
    "/s1K+NSbTGWz/TjGMPh8CQ6RucZCLv5anHzWJjF/NWJrFIhy24fcpKXlgRiky4WAawDfU3YP0BMx"
    "t9l3Dm5oCG5Z69AqEN1kgHg2epx+l+lZBcmJCcN0ASURML5uFIS80sZsDwO3BSkUxDjLJhBI+qiZ"
    "P3aixAC/qEGLjsBNlLol9VZ7pfGEXiMlneJIC5/YKuizVzNFKZZEeoy/0B8Zm+nzKBgSWG52lCO"
    "1w+nCg6XpCtklTJXeIg283hw7TmmsZXR+SMbjbrEOvZ3fP2VxIgeR28Y90ZStd3F9VuA5RVynb/"
    "whITPAo9b75Zr4Ta6Mj3URm26QZYMn/FnbuTegcoRcFEZ9FOqM5T6MTdtr/n74lIT/ug0eeOzmZ6"
    "QTFg33otX+bFRsIolvykE1jive4PuESaT8zzVeFWDAMDtozNgLctkGD1ZjkEyZtJrLl5ya0m5do"
    "H/ScpaZCZVl6pNUOCybMc/kxC6EAmSJY24L0yYKD1Nkddsnb/ItVKi/2nXpQNMu1PT5prW83vV8d"
    "67WowuUs0HdY4H8AMLGvdL/WHEj3ZnqMqAQQP9u3Ai9t+5eQ02GDwy0ODjdzi0xlp70W+ow63/0+"
    "+YDEX1M0iwgUHwbrJvfpklkZQvw3+kv3vUPItdwroczk9icflf55W1zOEKAcJVAIXpcMCU9AgMB"
    "AAGjggGVMIIBkTAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBQUyWOKMC7USvtulPPm40B+9ezN4jAf"
    "BgNVHSMEGDAWgBTvb1NK6eQGfHrK4pBW9i/USezLTjAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0lAQH/"
    "BAwwCgYIKwYBBQUHAwgwgZUGCCsGAQUFBwEBBIGIMIGFMCQGCCsGAQUFBzABhhhodHRwOi8vb2Nz"
    "cC5kaWdpY2VydC5jb20wXQYIKwYBBQUHMAKGUWh0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9E"
    "aWdpQ2VydFRydXN0ZWRHNFRpbWVTdGFtcGluZ1JTQTQwOTZTSEEyNTYyMDI1Q0ExLmNydDBfBgNV"
    "HR8EWDBWMFSgUqBQhk5odHRwOi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRU"
    "aW1lU3RhbXBpbmdSU0E0MDk2U0hBMjU2MjAyNUNBMS5jcmwwIAYDVR0gBBkwFzAIBgZngQwBBAIw"
    "CwYJYIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUAA4ICAQCNxTphHp1SCt+ZrAmAfn0oQLFr0mLywSLa"
    "DXQIENoyKqxrFbJblzCVP/pkXmwXOdrOpWygLzlT12os5ipDCy35RBCg2UMeApEtrfGhz45F4Wt"
    "4WGdNdIbRWt3YTYJmpR+b7lr4d7Uwn+H600u4D7RnOGf8Wj4UNgAdZkfHhHv1mx9EVh71SJelcE"
    "N/oORSjXzdjfw1iZH9d8Nh/thn6hH23d+VsPAr6GAYyzSA02nXD1nYLI7Ijmiv+xLCiYC41DSFYL"
    "3GhTiy0PxpawPtGRyaBVGzq+UiTfM8pD7KVyF5aQyWP4KhVGUUTnmm/RlYJoW3TiXA/+t0YcT2oR"
    "VBm3JETjajHug2AL+v5jhtKVnd3D0rbHXEu27o+Q8p4sEWPMqKDB+qbceb6T/6WcwTwXmQ9lOCLL"
    "YcsQeSWmvKqzpAec9etE14jOQAzLKWdE3w/TCaKtLRaRT7LCkRYVnhA2D73FLje1O5b3HR5eHs0N"
    "zU/+xX7NbEdcofy0W3Wdwd1XOqtlpg/JgwtKfZM5dqO94lbUveOiJBI+xZEbGRsMNbXmMREUTgu"
    "+Oca7Y73MPWcslIx2VhkSKSXjDbD6rgg39H5Mh7QfieAIjWagkJNt68Yfim6cjEzVSiLSeZfdkr5"
    "dtFPTW6jATlWJdYeeDRGCyatf8R1hSjzSvdN8yWQPT9gzCCBrQwggScoAMCAQICEA3HrFcF/yGZ"
    "LkBDIgw6SYYwDQYJKoZIhvcNAQELBQAwYjELMAkGA1UEBhMCVVMxFTATBgNVBAoTDERpZ2lDZXJ0"
    "IEluYzEZMBcGA1UECxMQd3d3LmRpZ2ljZXJ0LmNvbTEhMB8GA1UEAxMYRGlnaUNlcnQgVHJ1c3Rl"
    "ZCBSb290IEc0MB4XDTI1MDUwNzAwMDAwMFoXDTM4MDExNDIzNTk1OVowaTELMAkGA1UEBhMCVVMx"
    "FzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRp"
    "bWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMTCCAiIwDQYJKoZIhvcNAQEBBQADggIP"
    "ADCCAgoCggIBALR4MdMKmEFyvjxGwBysddujRmh0tFEXnU2tjQ2UtZmWgyxU7UNqEY81FzJsQqr5"
    "G7A6c+Gh/qm8Xi4aPCOo2N8S9SLrC6Kbltqn7SWCWgzbNfiR+2fkHUiljNOqnIVD/gG3SYDEAd4d"
    "g2dDGpeZGKe+42DFUF0mR/vtLa4+gKPsYfwEu7EEbkC9+0F2w4QJLVSTEG8yAR2CQWIM1iI5PHg6"
    "2IVwxKSpO0XaF9DPfNBKS7Zazch8NF5vp7eaZ2CVNxpqumzTCNSOxm+SAWSuIr21Qomb+zzQWKhx"
    "KTVVgtmUPAW35xUUFREmDrMxSNlr/NsJyUXzdtFUUt4aS4CEeIY8y9IaaGBpPNXKFifinT7zL2g"
    "dFpBP9qh8SdLnEut/GcalNeJQ55IuwnKCgs+nrpuQNfVmUB5KlCX3ZA4x5HHKS+rqBvKWxdCyQEE"
    "GcbLe1b8Aw4wJkhU1JrPsFfxW1gaou30yZ46t4Y9F20HHfIY4/6vHespYMQmUiote8ladjS/nJ0+"
    "k6MvqzfpzPDOy5y6gqztiT96Fv/9bH7mQyogxG9QEPHrPV6/7umw052AkyiLA6tQbZl1KhBtTasy"
    "SkuJDpsZGKdlsjg4u70EwgWbVRSX1Wd4+zoFpp4Ra+MlKM2baoD6x0VR4RjSpWM8o5a6D8bpfm4C"
    "LKczsG7ZrIGNTAgMBAAGjggFdMIIBWTASBgNVHRMBAf8ECDAGAQH/AgEAMB0GA1UdDgQWBBTvb1NK"
    "6eQGfHrK4pBW9i/USezLTjAfBgNVHSMEGDAWgBTs1+OC0nFdZEzfLmc/57qYrhwPTzAOBgNVHQ8B"
    "Af8EBAMCAYYwEwYDVR0lBAwwCgYIKwYBBQUHAwgwdwYIKwYBBQUHAQEEazBpMCQGCCsGAQUFBzAB"
    "hhhodHRwOi8vb2NzcC5kaWdpY2VydC5jb20wQQYIKwYBBQUHMAKGNWh0dHA6Ly9jYWNlcnRzLmRp"
    "Z2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRSb290RzQuY3J0MEMGA1UdHwQ8MDowOKA2oDSGMmh0"
    "dHA6Ly9jcmwzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRSb290RzQuY3JsMCAGA1UdIAQZ"
    "MBcwCAYGZ4EMAQQCMAsGCWCGSAGG/WwHATANBgkqhkiG9w0BAQsFAAOCAgEAF877FoAc/gc9EXZx"
    "ML2+C8i1NKZ/zdCHxYgaMH9Pw5tcBnPw6O6FTGNpoV2V4wzSUGvI9NAzaoQk97frPBtIj+ZLzdp+"
    "yXdhOP4hCFATuNT+ReOPK0mCefSG+tXqGpYZ3essBS3q8nL2UwM+NMvEuBd/2vmdYxDCvwzJv2sR"
    "UoKEfJ+nN57mQfQXwcAEGCvRR2qKtntujB71WPYAgwPyWLKu6RnaID/B0ba2H3LUiwDRAXx1Neq9"
    "ydOal95CHfmTnM4I+ZI2rVQfjXQA1WSjjf4J2a7jLzWGNqNX+DF0SQzHU0pTi4dBwp9nEC8EAqo"
    "xW6q17r0z0noDjs6+BFo+z7bKSBwZXTRNivYuve3L2oiKNqetRHdqfMTCW/NmKLJ9M+MtucVGyOx"
    "iDf06VXxyKkOirv6o02OoXN4bFzK0vlNMsvhlqgF2puE6FndlENSmE+9JGYxOGLS/D284NHNboDG"
    "cmWXfwXRy4kbu4QFhOm0xJuF2EZAOk5eCkhSxZON3rGlHqhpB/8MluDezooIs8CVnrpHMiD2wL40"
    "mm53+/j7tFaxYKIqL0Q4ssd8xHZnIn/7GELH3IdvG2XlM9q7WP/UwgOkw/HQtyRN62JK4S1C8uw"
    "3PdBunvAZapsiI5YKdvlarEvf8EA+8hcpSM9LHJmyrxaFtoza2zNaQ9k+5t1wwggWNMIIEdaADAgEC"
    "AhAOmxiO+dAt5+/bUOIIQBhaMA0GCSqGSIb3DQEBDAUAMGUxCzAJBgNVBAYTAlVTMRUwEwYDVQQK"
    "EwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xJDAiBgNVBAMTG0RpZ2lD"
    "ZXJ0IEFzc3VyZWQgSUQgUm9vdCBDQTAeFw0yMjA4MDEwMDAwMDBaFw0zMTExMDkyMzU5NTlaMGIx"
    "CzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2Vy"
    "dC5jb20xITAfBgNVBAMTGERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBHNDCCAiIwDQYJKoZIhvcNAQEB"
    "BQADggIPADCCAgoCggIBAL/mkHNo3rvkXUo8MCIwaTPswqclLskhPfKK2FnC4SmnPVirdprNrnsb"
    "hA3EMB/zG6Q4FutWxpdtHauyefLKEdLkX9YFPFIPUh/GnhWlfr6fqVcWWVVyr2iTcMKyunWZanMy"
    "lNEQRBAu34LzB4TmdDttceItDBvuINXJIB1jKS3O7F5OyJP4IWGbNOsFxl7sWxq868nPzaw0QF+x"
    "embud8hIqGZXV59UWI4MK7dPpzDZVu7Ke13jrclPXuU15zHL2pNe3I6PgNq2kZhAkHnDeMe2scS1"
    "ahg4AxCN2NQ3pC4FfYj1gj4QkXCrVYJBMtfbBHMqbpEBfCFM1LyuGwN1XXhm2ToxRJozQL8I11pJ"
    "pMLmqaBn3aQnvKFPObURWBf3JFxGj2T3wWmIdph2PVldQnaHiZdpekjw4KISG2aadMreSx7nDmOu"
    "5tTvkpI6nj3cAORFJYm2mkQZK37AlLTSYW3rM9nF30sEAMx9HJXDj/chsrIRt7t/8tWMcCxBYKqx"
    "YxhElRp2Yn72gLD76GSmM9GJB+G9t+ZDpBi4pncB4Q+UDCEdslQpJYls5Q5SUUd0viastkF13nqs"
    "X40/ybzTQRESW+UQUOsxxcpyFiIJ33xMdT9j7CFfxCBRa2+xq4aLT8LWRV+dIPyhHsXAj6Kxfgo"
    "mmfXkaS+YHS312amyHeUbAgMBAAGjggE6MIIBNjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTs"
    "1+OC0nFdZEzfLmc/57qYrhwPTzAfBgNVHSMEGDAWgBRF66Kv9JLLgjEtUYunpyGd823IDzAOBgNV"
    "HQ8BAf8EBAMCAYYweQYIKwYBBQUHAQEEbTBrMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdp"
    "Y2VydC5jb20wQwYIKwYBBQUHMAKGN2h0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2Vy"
    "dEFzc3VyZWRJRFJvb3RDQS5jcnQwRQYDVR0fBD4wPDA6oDigNoY0aHR0cDovL2NybDMuZGlnaWNl"
    "cnQuY29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENBLmNybDARBgNVHSAECjAIMAYGBFUdIAAwDQYJ"
    "KoZIhvcNAQEMBQADggEBAHCgv0NcVec4X6CjdBs9thbX979XB72arKGHLOyFXqkauyL4hxppVCLt"
    "pIh3bb0aFPQTSnovLbc47/T/gLn4offyct4kvFIDyE7QKt76LVbP+fT3rDB6mouyXtTP0UNEm0Mh"
    "65ZyoUi0mcudT6cGAxN3J0TU53/oWajwvy8LpunyNDzs9wPHh6jSTEAZNUZqaVSwuKFWjuyk1T3o"
    "sdz9HNj0d1pcVIxv76FQPfx2CWiEn2/K2yCNNWAcAgPLILCsWKAOQGPFmCLBsln1VWvPJ6tsds5v"
    "Iy30fnFqI2si/xK4VC0nftg62fC2h5b9W9FcrBjDTZ9ztwGpn1eqXijiuZQxggN8MIIDeAIBATB9"
    "MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNl"
    "cnQgVHJ1c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNP"
    "fkVO28MPj/mSGDUwDQYJYIZIAWUDBAIBBQCggdEwGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEE"
    "MBwGCSqGSIb3DQEJBTEPFw0yNjEyMDcxNTU4NThaMCsGCyqGSIb3DQEJEAIMMRwwGjAYMBYEFFHZ"
    "q9oDSXPYT0JmrKSCSOazacQ5MC8GCSqGSIb3DQEJBDEiBCAt/np9tvmnVkabWhrNLufKlJlAAgan"
    "VzGKNbobiVHvejA3BgsqhkiG9w0BCRACLzEoMCYwJDAiBCAtoJ2n9BMfn+cttsXm6cllZ1WvBD8e"
    "p0LMDSEg4UHr/DANBgkqhkiG9w0BAQEFAASCAgCuqgEPtqzTLiIdWD7VvP9iU7Zqdqx1kgBEBR4g"
    "GvekBJKq9Qr/DJGE36R42Xn43c+5Ys1o+cW0FChvQiKbd3rsjvEQ1MY9I2zgbQ8r624oSuJCRsWo"
    "ZzuZ6rTGjWwSLrCLQw7idleas6owMK0q/EtpRtNEvpwcb5GA3RZHXKgM/xTqR01N+BxAjpmu8v06"
    "Qn+zqGTzmj5C7nUPRD0DiW7HWmXpOMXTIvlMd/VPAReDVBo1eYaadwYULh9lyTmLJlmSkOXXFRQK"
    "ZYls19nl5k27oGBUFN7sSbFMQ7dR6RMpaaHPxzjqE6JI5i0wySHi6zfM8apCtGysa+BM2TFv2Nvx"
    "0JNeLeybxbdRCivv1QfyHb28fHL9piFpNxJLpMn86Eb7oU7i215eZZuLgkwAfU+BxFc0qe0I4Vwe"
    "qEZtEMEJlwKZpz7n0L9GXxKYP460fablgco7fQkEniRoQo5WL1fdLkvH2G+KCtboHFwhblpczqH2"
    "Qw7SzYYIdpA5L6mPEabbueNx4XBNWN125RncWlbShaS0wRANkr91SqetDRvSrSOH3IFEnT6m7qu1"
    "hJDPIwjz2WqdFavB+4e+foNrVuoJixRH5k7+hrkaOtG1eWDW8+QnHFRGt7kZkgR3dY7GgwmdK0Sq"
    "BS7G/iDx+BiDVjfU5mH/D3pn+w5qzbbqJbeE3A=="
)
_SECTIGO_TSR_B64 = (
    "MIIZ6DADAgEAMIIZ3wYJKoZIhvcNAQcCoIIZ0DCCGcwCAQMxDzANBglghkgBZQMEAgIFADCCAQIG"
    "CyqGSIb3DQEJEAEEoIHyBIHvMIHsAgEBBgorBgEEAbIxAgEBMDEwDQYJYIZIAWUDBAIBBQAEIMTq"
    "71LeP+BhMhIBbyaDZAcGBbH6ILWEXALQ6Wyfv3F3AhUAt3Lbes+RRkomUwUr0enNzIw2i+gYDzI"
    "wMjYxMjA3MTU1ODU4WgIIaAjBMLaAxIWgdqR0MHIxCzAJBgNVBAYTAkdCMRcwFQYDVQQIEw5HcmVh"
    "dGVyIExvbmRvbjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMTAwLgYDVQQDEydTZWN0aWdvIFB1"
    "YmxpYyBUaW1lIFN0YW1waW5nIFNpZ25lciBSMzegghQXMIIG4jCCBMqgAwIBAgIRAOdO8lWwUE/6"
    "26bf9/yLoxUwDQYJKoZIhvcNAQEMBQAwVTELMAkGA1UEBhMCR0IxGDAWBgNVBAoTD1NlY3RpZ28g"
    "TGltaXRlZDEsMCoGA1UEAxMjU2VjdGlnbyBQdWJsaWMgVGltZSBTdGFtcGluZyBDQSBSNDEwHhcN"
    "MjYwMzI1MDAwMDAwWhcNMzcwNjI0MjM1OTU5WjByMQswCQYDVQQGEwJHQjEXMBUGA1UECBMOR3Jl"
    "YXRlciBMb25kb24xGDAWBgNVBAoTD1NlY3RpZ28gTGltaXRlZDEwMC4GA1UEAxMnU2VjdGlnbyBQ"
    "dWJsaWMgVGltZSBTdGFtcGluZyBTaWduZXIgUjM3MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIIC"
    "CgKCAgEAsv/DbUvcUNlFLQURd9m4+1St5+JudFKo5P803Iks4mFeNB9SymodP6BJJWBuNhOFQj9w"
    "77AVAeg5qQpA2dIwp2QTyBHr2h9eWSTkMBVj9mV6+WI5SaW+vDZW7PhJTbysd9v9WB3Xt6qlEi8m"
    "47pcTy8+k/OfhziKiuzNQXqfC7KcoRD/6up8OZBsU0qxr7n5nh/iRfAp1QXFTBQONBZSGIdHAyVR"
    "YYX033VoC8v71rizEKCpH97Pxbwcn9eq9K7W8h5v4npsMUoqCS/c8mQwylDQGx15dHYV6NlcVFdj"
    "XD11l7qCrIy/unH5OlZtgx58QJRXRbGgQyBdSTpEpwuj3i5Qc52Z9m7hd7yCGCXKujf83hUQpOPx"
    "1w8+84EbEUTHVAfq4cpORaGWgY8NJy6txmd3wpS1MeXrOaVAMczTgzAZ+yZBWIqdgQBgTxEeXldE"
    "ToZOrRkxvn1IjIlfr4I4NWJz+Rb52FshLVnkA/wdoad789Eb7XZDNKd4oMmnc636TgauaaVZP2LL"
    "oU0JD/fYr53hwBn4uXu5ZsSfpnqAT60S7szJm/Na882xEoyRzLJ+UVbXOlHLO63DKkAtdz1CDuwW"
    "xgRE1drnwplepT06dz+1yTr5p1AkUz21bzE6cT/8/kjh4OPzggYYqrOBQPfuKEL5ZJPcN9jRgEpY"
    "vRlq5ucCAwEAAaOCAY4wggGKMB8GA1UdIwQYMBaAFDp0pQxnxkJQwv21/Me7KTSC9Hq5MB0GA1Ud"
    "DgQWBBRhEOl6Eq9RxIXU8s+kdA9QzSCv+DAOBgNVHQ8BAf8EBAMCBsAwDAYDVR0TAQH/BAIwADAW"
    "BgNVHSUBAf8EDDAKBggrBgEFBQcDCDBKBgNVHSAEQzBBMAgGBmeBDAEEAjA1BgwrBgEEAbIxAQIB"
    "AwgwJTAjBggrBgEFBQcCARYXaHR0cHM6Ly9zZWN0aWdvLmNvbS9DUFMwSgYDVR0fBEMwQTA/oD2g"
    "O4Y5aHR0cDovL2NybC5zZWN0aWdvLmNvbS9TZWN0aWdvUHVibGljVGltZVN0YW1waW5nQ0FSNDEu"
    "Y3JsMHoGCCsGAQUFBwEBBG4wbDBFBggrBgEFBQcwAoY5aHR0cDovL2NydC5zZWN0aWdvLmNvbS9T"
    "ZWN0aWdvUHVibGljVGltZVN0YW1waW5nQ0FSNDEuY3J0MCMGCCsGAQUFBzABhhdodHRwOi8vb2Nz"
    "cC5zZWN0aWdvLmNvbTANBgkqhkiG9w0BAQwFAAOCAgEAA+o9jdGszfoZepOmygef1OlbkjrPd2QW"
    "9z3M8vVbQSCruPeO2eRsC9GhZ4CMZfhkrixayYD67gQkbyiRCbJu5L/i0NQjlQhBvbWfiEba+KHF"
    "KGud5YHRWhDZUtDeMIJGZG0BD7/sftZUo2Ifk+CXi/ZlM50+xK3OkqeXVi5GubDD/5txmYuqCT3T"
    "3LAilmoB+5th9sQxiMhyQuT3R/aYb4vypoZJLYklUzTalXleW1nV9s4UROlE389CHDKAi/fepRSM"
    "nV8TghODDQxwzNGrOJZ04k/yhzHHDupfHPU51FYJqXIvWq9SAAWdlNV1JGIxhkp/TAtxBwz/Vd/V"
    "bgVb2d9/wRFfxFkka39O0+4xaZSl/oEK/1DqjxjJRO2Se9lGlJDScu21Zd23Cys3aYyB8y5H/+D"
    "FWtVe8PMKgr+VuIDp0Rk5bneVDAEW0TPAT8Ufwl2F6DJiDg/KZk5NmsYES+CxvF7bnISEnQh0ZrW"
    "nAJixquV0mElUx01wA5TuPIgyodxzNq/fC0hen9LBtdnfFfSZ+wt8A1Injsbio+DHVq1voYiVNpB"
    "fO7+nh9NB4AhRXNldPgr3zgjJ+47s0uNYy2iDXAZSlkP3ym/7gy31jlu989SNpRWO14/LUNV2LSu"
    "XkRI1iLTPI6ZdXG0DnPPG7UftF0tk5m6BP9eNfr2tj1swgganMIIEj6ADAgECAhEAkKwIciD9xafE"
    "a1zHDfc9BjANBgkqhkiG9w0BAQwFADBXMQswCQYDVQQGEwJHQjEYMBYGA1UEChMPU2VjdGlnbyBM"
    "aW1pdGVkMS4wLAYDVQQDEyVTZWN0aWdvIFB1YmxpYyBUaW1lIFN0YW1waW5nIFJvb3QgUjQ2MB4X"
    "DTI2MDMyNTAwMDAwMFoXDTQxMDMyNDIzNTk1OVowVTELMAkGA1UEBhMCR0IxGDAWBgNVBAoTD1Nl"
    "Y3RpZ28gTGltaXRlZDEsMCoGA1UEAxMjU2VjdGlnbyBQdWJsaWMgVGltZSBTdGFtcGluZyBDQSBS"
    "NDEwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQCu5EqiAa2CHGL5Zi1bmgPM8NUXwYZJ"
    "+BtQqHps43GLTC+sjVLypsBh+8uv+TLkgtVGD//vSmA0qrzELf9YRCh2MTAA/aGaQZKGg0BRCmzi"
    "R3pbCnvgWjtGXBDUyn3j3K2lZAO8KxgFtlxwOYEAkL+CCqK4v9zzTl8ZwzDpPMiDIFa5THk8an1i"
    "eF5I09cXNrPQw+1ER1liThaG0z6FrOpqwxZWmPRZQBw2E32878UB1bL0Zp91vuWZgsMpNNiPCoBj"
    "0/1F+LE8+NRokfqacFI0F2tftrRB2W7HQClLR9zjxFbWb5be2rceIfNyHUUfKGIvMI2NzoxSlxXn"
    "FqUG887D8W1Cj8DFok688JKxWvHR/9aQykSbd+9Vutj36ij2sgq/125wTpUZ/AgC0ph50bRs7gFr"
    "UyaXE9wSsOqMvCCC+sEm7vd/BemSG0TSHNXSmyCba+FCzekeWX03TRIcF3Laqd0Rw24OH7jpei4z"
    "aGhcI7nfdhBA4c8RScxNY6jeHLHHmSMMTk9Wqn7H4dLhUBP5YEwbgbN4uv1i9ltTnHli8t1xHV0S"
    "tX9BFgrnmunTX19kUXY1H5ORJbRZyZDdvm1oZyteDj0SnMozr+YSmdIleDUTXdfoY7b2taz8s2+Q"
    "bOxLxcahEIYGWzqu6h955tKwcANHcZ4gTmAhT3btuOiQsQIDAQABo4IBbjCCAWowHwYDVR0jBBgw"
    "FoAU9ndq3T/9ARP/FqFsggIv0Ao9FCUwHQYDVR0OBBYEFDp0pQxnxkJQwv21/Me7KTSC9Hq5MA4G"
    "A1UdDwEB/wQEAwIBhjASBgNVHRMBAf8ECDAGAQH/AgEAMBMGA1UdJQQMMAoGCCsGAQUFBwMIMCMG"
    "A1UdIAQcMBowCAYGZ4EMAQQCMA4GDCsGAQQBsjEBAgEDCDBMBgNVHR8ERTBDMEGgP6A9hjtodHRw"
    "Oi8vY3JsLnNlY3RpZ28uY29tL1NlY3RpZ29QdWJsaWNUaW1lU3RhbXBpbmdSb290UjQ2LmNybDB8"
    "BggrBgEFBQcBAQRwMG4wRwYIKwYBBQUHMAKGO2h0dHA6Ly9jcnQuc2VjdGlnby5jb20vU2VjdGln"
    "b1B1YmxpY1RpbWVTdGFtcGluZ1Jvb3RSNDYucDdjMCMGCCsGAQUFBzABhhdodHRwOi8vb2NzcC5z"
    "ZWN0aWdvLmNvbTANBgkqhkiG9w0BAQwFAAOCAgEAMt5SR2bxngNm+N8oc6Gq76Gx1c235fkX7jw8"
    "Ho9MAkJGADerHE7dhsBXttqmzgr/7ZZahZSykGRPhPY1crj028kB8KzO0dKC2qQBAwtfgqMLKkkX"
    "/6bYq2uT33eD6ByAp2/XKD0LcmZh0kKecvSBr6ln9ajX6u1dnx2fA7xEKy1M3qBhfQSUWLtjs2n"
    "Ft0ELVLptzTlX9ID0cL+iOPfdboZ3CelT+JXKVKR2Sge0d4YiFAtPZkfSo8z1Z1x7y/Z9mwMIlB"
    "AnyuWXs4YsNuxdrYIt/QxE31PDOJ9DesS4Bc7H9OTORlEV/AvfiF/VepKZpira1MzLYuCw+uoLZn"
    "/pkpvd+CvNTS+mEHjBJNa6WK1j8qXFu+jIq+sG9QILHiyB6p/xpHrkJu8zkw393+VqF9eKlTY2V"
    "jRxdycZLrVemZ4Yp3wi33b+W58CllH3HqjmowlZ7SOrgmx8YwYOkgrHsXOQHyBp6O4FRb8In0+Fz"
    "jT7ElGie9V7CfhL3IlVFZ4zjuKsZtH1iU3fGu4z/JnOGT6sCb0BbTqe/uhvpFCQBdH5xPGIA/Lrb"
    "QUXjU2tWJgHhTIqnN/HvHyOHi5tM4zP3nhgh2rJ6Kqq2xsHBeNYs/R18xQ8DeIg+c90Eoaeh0YlN"
    "1KU8AyYol3K9M+qY5ez8syd/7ZlrRnoVewgH3P1pcswggaCMIIEaqADAgECAhA2wrC9fBs656Oz"
    "3TbLyXVoMA0GCSqGSIb3DQEBDAUAMIGIMQswCQYDVQQGEwJVUzETMBEGA1UECBMKTmV3IEplcnNl"
    "eTEUMBIGA1UEBxMLSmVyc2V5IENpdHkxHjAcBgNVBAoTFVRoZSBVU0VSVFJVU1QgTmV0d29yazEu"
    "MCwGA1UEAxMlVVNFUlRydXN0IFJTQSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTAeFw0yMTAzMjIw"
    "MDAwMDBaFw0zODAxMTgyMzU5NTlaMFcxCzAJBgNVBAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExp"
    "bWl0ZWQxLjAsBgNVBAMTJVNlY3RpZ28gUHVibGljIFRpbWUgU3RhbXBpbmcgUm9vdCBSNDYwggIi"
    "MA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQCIndi5RWedHd3ouSaBmlRUwHxJBZvMWhUP2ZQQ"
    "RLRBQIF3FJmp1OR2LMgIU14g0JIlL6VXWKmdbmKGRDILRxEtZdQnOh2qmcxGzjqemIk8et8sE6J"
    "+N+Gl1cnZocew8eCAawKLu4TRrCoqCAT8uRjDeypoGJrruH/drCio28aqIVEn45NZiZQI7YYBex"
    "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"
    "SmVyc2V5MRQwEgYDVQQHEwtKZXJzZXkgQ2l0eTEeMBwGA1UEChMVVGhlIFVTRVJUUlVTVCBOZXR3"
    "b3JrMS4wLAYDVQQDEyVVU0VSVHJ1c3QgUlNBIENlcnRpZmljYXRpb24gQXV0aG9yaXR5AhA2wrC9"
    "fBs656Oz3TbLyXVoMA0GCSqGSIb3DQEBAQUABIICAKe/SpdDob0Vn9GiMDKNajhMyeCdi1ndPw2A"
    "pSGqXERb1ofV5f8Au8WNhXXKyPoMnT8WNBfKkM1igW1alF0PBZxTGPFScFWLgUZKlauCn7amPx9E"
    "ofY/lLNhPjr0TvWXBZi9HyXO251lY2ihTObx09nLg1qnOXJT5QABi5DqMypw3J706G/DMrgR8D0I"
    "TprVRtMCZ/w5R4fo0jKqt+teArc80hNONKbBiSR4fy/EhhRN45RlVT8DOiIeXCJf/HQw2eD3MLX8"
    "nRE8IYCzFYK/jKYyCVocgIBG/RCrZzfCh/CRUUXrEEe6jn232+aXoK3eWywWt4ZQDMWqknK/kwyS"
    "iBhrDOkRKP4+KmrvB5k27IEiIr4eoPaJxjZULSw6CgVmJKpulFG9WqCrGczzmkxMtIfcsdNrYWro"
    "9SlwEzni8pOFHY18aN5jtPv5u7YXcqR34f8u7Wpg2eb5VO667PLJavEcyneghv5Ykx1AddtOB2fR"
    "09KHIvI8sve9GjyfJ7EkuqRsjFoJeBPlRmYvcSV79WyecLlRAtmP0YL0kokSPWggo9MXMBcw4RHT"
    "YXJu4C7MotzKfRd2ljbeYx1sZ3bJ51JhzziXb49Fsf/punxoid2F7n6GQBxLxM2uBVHCFcSUVKQu"
    "O0ZtOQkjBTzh5VeKgtLJEDM7EMh09OSSoSTn/Z9I"
)
# Real FreeTSA rejection response (HTTP 200, PKIStatus=2 rejection)
_FREETSA_FAKE200_REJECT_DER = bytes.fromhex(
    "3035303302010230280c264572726f7220647572696e672073657269616c206e756d6265722067656e65726174696f6e2e030406000040"
)


def _load():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("multi_tsa_rfc3161_handler", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestMultiTsaRfc3161Failover(unittest.TestCase):
    def test_build_tsq_der_matches_openssl_and_embeds_nonce(self) -> None:
        mod = _load()
        tsq = mod.build_tsq_der(_FIXTURE_DIGEST, cert_req=True, nonce=0x0123456789ABCDEF)
        self.assertEqual(tsq[0], 0x30)
        self.assertIn(bytes.fromhex(_FIXTURE_DIGEST), tsq)
        if shutil.which("openssl"):
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "req.tsq"
                p.write_bytes(tsq)
                proc = subprocess.run(
                    ["openssl", "ts", "-query", "-in", str(p), "-text"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
            self.assertIn("Hash Algorithm: sha256", proc.stdout)
            self.assertIn("Certificate required: yes", proc.stdout)
            self.assertIn("0x0123456789ABCDEF", proc.stdout)

    def test_offline_verify_real_digicert_and_sectigo_tsrs(self) -> None:
        mod = _load()
        for b64, expected_serial in (
            (_DIGICERT_TSR_B64, "0xcc2485a8b0dbd1185c6e8d6659c00bd6"),
            (_SECTIGO_TSR_B64, "0xb772db7acf91464a2653052bd1e9cdcc8c368be8"),
        ):
            res = mod.handle({"mode": "verify", "sha256": _FIXTURE_DIGEST, "tsr_base64": b64})
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["pki_status"], "granted")
            self.assertEqual(res["serial_number_hex"], expected_serial)
            self.assertTrue(res["digest_verified"])
            self.assertTrue(res["cms_digest_verified"])
            self.assertTrue(res["cms_signature_verified"])
            self.assertTrue(res["cert_valid_at_gentime"])
            self.assertEqual(res["tsa_certificates_count"], 3)

    def test_tamper_rejection_on_digest_and_signature_bits(self) -> None:
        mod = _load()
        # 1. Wrong digest
        wrong_sha = "0" * 64
        bad_digest = mod.handle({"mode": "verify", "sha256": wrong_sha, "tsr_base64": _DIGICERT_TSR_B64})
        self.assertFalse(bad_digest["ok"])
        self.assertEqual(bad_digest["outcome"], "fail")

        # 2. Tamper one signature byte near the end of DigiCert TSR DER
        raw = bytearray(base64.b64decode(_DIGICERT_TSR_B64))
        raw[-10] ^= 0x55
        tampered_b64 = base64.b64encode(bytes(raw)).decode("ascii")
        bad_sig = mod.handle({"mode": "verify", "sha256": _FIXTURE_DIGEST, "tsr_base64": tampered_b64})
        self.assertFalse(bad_sig["ok"])
        self.assertIn("signature", bad_sig["detail"].lower())

        # 3. FreeTSA fake-200 rejection DER
        parsed_rej = mod.verify_tsr_der(_FREETSA_FAKE200_REJECT_DER, expected_sha256=_FIXTURE_DIGEST)
        self.assertFalse(parsed_rej["ok"])
        self.assertEqual(parsed_rej["pki_status"], "rejection")
        self.assertIn("serial number generation", parsed_rej["status_string"])

    def test_failover_recovers_from_http500_and_fake200_rejection(self) -> None:
        mod = _load()
        sectigo_bytes = base64.b64decode(_SECTIGO_TSR_B64)

        def fake_poster(url: str, _tsq: bytes, _timeout: float) -> tuple[int, str, bytes]:
            if "freetsa" in url:
                return 200, "application/timestamp-reply", _FREETSA_FAKE200_REJECT_DER
            if "digicert" in url:
                return 503, "text/plain", b"upstream maintenance"
            return 200, "application/timestamp-reply", sectigo_bytes

        res = mod.issue_multi_tsa_timestamp(
            {
                "sha256": _FIXTURE_DIGEST,
                "tsa_order": ["freetsa", "digicert", "sectigo"],
                "use_nonce": False,
            },
            poster=fake_poster,
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["tsa_provider"], "sectigo.com")
        self.assertTrue(res["failover_used"])
        self.assertEqual(len(res["attempts"]), 3)
        self.assertEqual(res["attempts"][0]["error"], "TSA_PKI_REJECTED")
        self.assertEqual(res["attempts"][1]["error"], "HTTP_503")
        self.assertTrue(res["attempts"][2]["ok"])
        self.assertTrue(res["cms_signature_verified"])

    def test_all_fail_and_invalid_inputs_fail_closed_zero_charge(self) -> None:
        mod = _load()

        def always_down(_url: str, _tsq: bytes, _timeout: float) -> tuple[int, str, bytes]:
            raise ConnectionError("network unreachable")

        all_fail = mod.issue_multi_tsa_timestamp({"sha256": _FIXTURE_DIGEST}, poster=always_down)
        self.assertFalse(all_fail["ok"])
        self.assertEqual(all_fail["outcome"], "fail")
        self.assertEqual(all_fail["error"], "ALL_TSAS_FAILED")

        bad_hex = mod.handle({"sha256": "not-a-digest"})
        self.assertFalse(bad_hex["ok"])
        self.assertEqual(bad_hex["outcome"], "fail")

        bad_mode = mod.handle({"sha256": _FIXTURE_DIGEST, "mode": "bogus"})
        self.assertFalse(bad_mode["ok"])
        self.assertEqual(bad_mode["error"], "INVALID_MODE")

    def test_probe_health_computes_999_plus_composite_availability(self) -> None:
        mod = _load()
        dc_bytes = base64.b64decode(_DIGICERT_TSR_B64)
        sc_bytes = base64.b64decode(_SECTIGO_TSR_B64)
        probe_sha = _FIXTURE_DIGEST

        def probe_poster(url: str, _tsq: bytes, _timeout: float) -> tuple[int, str, bytes]:
            if "digicert" in url:
                return 200, "application/timestamp-reply", dc_bytes
            if "sectigo" in url:
                return 200, "application/timestamp-reply", sc_bytes
            return 200, "application/timestamp-reply", _FREETSA_FAKE200_REJECT_DER

        # Probe without nonce since fixture TSRs were issued without the test's random nonce
        orig = mod._parse_nonce_arg
        mod._parse_nonce_arg = lambda raw, use_nonce=True: None  # type: ignore[assignment]
        try:
            res = mod.probe_tsa_health({"sha256": probe_sha, "include_tsr_base64": False}, poster=probe_poster)
        finally:
            mod._parse_nonce_arg = orig  # type: ignore[assignment]
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["healthy_providers_count"], 2)
        self.assertTrue(res["sla_99_9_met"])
        self.assertGreaterEqual(res["composite_availability_pct"], 99.9)
        self.assertEqual(res["tsr_base64"], "")

    def test_local_text_hashing_never_exposes_plaintext(self) -> None:
        mod = _load()
        captured_tsqs: list[bytes] = []
        secret_text = "CONFIDENTIAL_MERKLE_PAYLOAD_DO_NOT_TRANSMIT"
        expected_sha = hashlib.sha256(secret_text.encode("utf-8")).hexdigest()

        def spy_poster(_url: str, tsq: bytes, _timeout: float) -> tuple[int, str, bytes]:
            captured_tsqs.append(tsq)
            raise RuntimeError("stop")

        out = mod.issue_multi_tsa_timestamp({"text": secret_text, "tsa_order": ["digicert"]}, poster=spy_poster)
        self.assertFalse(out["ok"])
        self.assertEqual(out["sha256"], expected_sha)
        self.assertEqual(len(captured_tsqs), 1)
        self.assertNotIn(b"CONFIDENTIAL", captured_tsqs[0])
        self.assertIn(bytes.fromhex(expected_sha), captured_tsqs[0])


if __name__ == "__main__":
    unittest.main()
