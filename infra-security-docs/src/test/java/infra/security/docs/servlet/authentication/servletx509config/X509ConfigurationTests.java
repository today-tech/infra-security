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

package infra.security.docs.servlet.authentication.servletx509config;

import java.security.cert.X509Certificate;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.web.authentication.preauth.x509.X509TestUtils;
import infra.test.web.mock.MockMvc;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;

import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.x509;
import static infra.security.test.web.mock.response.SecurityMockMvcResultMatchers.authenticated;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * Tests {@link DefaultX509Configuration} and {@link CustomX509Configuration}.
 *
 * @author Rob Winch
 */
@ExtendWith(InfraTestContextExtension.class)
public class X509ConfigurationTests {

	public final InfraTestContext infra = new InfraTestContext(this);

	@Autowired
	MockMvc mockMvc;

	@Test
	void x509WhenDefaultX509Configuration() throws Exception {
		this.infra.register(DefaultX509Configuration.class, Http200Controller.class).autowire();
		// @formatter:off
		this.mockMvc.perform(get("/").with(x509("rod.cer")))
			.andExpect(status().isOk())
			.andExpect(authenticated().withUsername("rod"));
		// @formatter:on
	}

	@Test
	void x509WhenDefaultX509ConfigurationXml() throws Exception {
		this.infra.testConfigLocations("DefaultX509Configuration.xml").autowire();
		// @formatter:off
		this.mockMvc.perform(get("/").with(x509("rod.cer")))
			.andExpect(authenticated().withUsername("rod"));
		// @formatter:on
	}

	@Test
	void x509WhenCustomX509Configuration() throws Exception {
		this.infra.register(CustomX509Configuration.class, Http200Controller.class).autowire();
		X509Certificate certificate = X509TestUtils.buildTestCertificate();
		// @formatter:off
		this.mockMvc.perform(get("/").with(x509(certificate)))
				.andExpect(status().isOk())
				.andExpect(authenticated().withUsername("luke@monkeymachine"));
		// @formatter:on
	}

	@RestController
	static class Http200Controller {
		@GetMapping("/**")
		String ok() {
			return "ok";
		}
	}
}
