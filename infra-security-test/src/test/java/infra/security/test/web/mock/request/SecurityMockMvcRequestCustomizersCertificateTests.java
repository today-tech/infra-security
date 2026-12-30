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

package infra.security.test.web.mock.request;

import java.security.cert.X509Certificate;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.x509;

@ExtendWith(MockitoExtension.class)
public class SecurityMockMvcRequestCustomizersCertificateTests {

	@Mock
	private X509Certificate certificate;

	private MockRequest request;

	@BeforeEach
	public void setup() {
		this.request = new MockRequest();
	}

	@Test
	public void x509SingleCertificate() {
		x509(this.certificate).customize(this.request, new MockServerHttpExchange(this.request));
		X509Certificate[] certificates = (X509Certificate[]) this.request
			.getAttribute("web.request.X509Certificate");
		assertThat(certificates).containsOnly(this.certificate);
	}

	@Test
	public void x509ResourceName() throws Exception {
		x509("rod.cer").customize(this.request, new MockServerHttpExchange(this.request));
		X509Certificate[] certificates = (X509Certificate[]) this.request
			.getAttribute("web.request.X509Certificate");
		assertThat(certificates).hasSize(1);
		assertThat(certificates[0].getSubjectDN().getName())
			.isEqualTo("CN=rod, OU=Spring Security, O=Spring Framework");
	}

}
