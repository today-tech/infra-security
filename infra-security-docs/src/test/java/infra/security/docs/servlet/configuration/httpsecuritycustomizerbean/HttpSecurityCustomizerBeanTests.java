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

package infra.security.docs.servlet.configuration.httpsecuritycustomizerbean;

import org.jetbrains.annotations.NotNull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;

import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.ResultMatcher;

import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.user;
import static org.assertj.core.api.Assertions.assertThat;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.header;

@ExtendWith(InfraTestContextExtension.class)
public class HttpSecurityCustomizerBeanTests {
	public final InfraTestContext infra = new InfraTestContext(this).mockMvcAfterInfraSecurityOk();

	@Autowired
	private MockMvc mockMvc;

	@Test
	void httpSecurityCustomizer() throws Exception {
		this.infra.register(HttpSecurityCustomizerBeanConfiguration.class).autowire();
		// @formatter:off
		this.mockMvc
			.perform(get("/"))
			.andExpect(redirectsToHttps());
		// headers are not sent back as a part of the redirect to https, so a separate request is necessary
		this.mockMvc.perform(get("https://localhost/").with(user("user")))
			.andExpect(cspIsObjectSrcNone());
		// @formatter:on
	}

	private static @NotNull ResultMatcher redirectsToHttps() {
		return mvcResult -> assertThat(
			mvcResult.getResponse().getRedirectedUrl()).startsWith("https://");
	}

	private static @NotNull ResultMatcher cspIsObjectSrcNone() {
		return header().string("Content-Security-Policy", "object-src 'none'");
	}

}
