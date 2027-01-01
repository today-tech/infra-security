/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Modifications Copyright 2026 - 2027 the TODAY authors.

/**
 * X.509 authentication requires a trusted transport to supply the verified client
 * certificate chain as the {@link infra.security.util.X509ClientCertificates#ATTRIBUTE}
 * exchange attribute. Enabling TLS alone does not populate the attribute.
 */
@NullMarked
package infra.security.web.authentication.preauth.x509;

import org.jspecify.annotations.NullMarked;
