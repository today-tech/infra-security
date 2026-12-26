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

package infra.security.config.http;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.BeanCreationException;
import infra.beans.factory.annotation.Autowired;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.stereotype.Controller;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.web.annotation.GetMapping;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * Tests scenarios with multiple &lt;http&gt; elements.
 *
 * @author Luke Taylor
 */
@ExtendWith(InfraTestContextExtension.class)
public class MultiHttpBlockConfigTests {

	private static final String CONFIG_LOCATION_PREFIX = "classpath:infra/security/config/http/MultiHttpBlockConfigTests";

	@Autowired
	MockMvc mvc;

	public final InfraTestContext spring = new InfraTestContext(this);

	@Test
	public void requestWhenUsingMutuallyExclusiveHttpElementsThenIsRoutedAccordingly() throws Exception {
		this.spring.configLocations(this.xml("DistinctHttpElements")).autowire();
		// @formatter:off
		this.mvc.perform(get("/first").with(httpBasic("user", "password")))
				.andExpect(status().isOk());
		MockHttpRequestBuilder formLoginRequest = post("/second/login")
				.param("username", "user")
				.param("password", "password")
				.with(csrf());
		this.mvc.perform(formLoginRequest)
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/"));
		// @formatter:on
	}

	@Test
	public void configureWhenUsingDuplicateHttpElementsThenThrowsWiringException() {
		assertThatExceptionOfType(BeanCreationException.class)
			.isThrownBy(() -> this.spring.configLocations(this.xml("IdenticalHttpElements")).autowire())
			.withCauseInstanceOf(IllegalArgumentException.class);
	}

	@Test
	public void configureWhenUsingIndenticallyPatternedHttpElementsThenThrowsWiringException() {
		assertThatExceptionOfType(BeanCreationException.class)
			.isThrownBy(() -> this.spring.configLocations(this.xml("IdenticallyPatternedHttpElements")).autowire())
			.withCauseInstanceOf(IllegalArgumentException.class);
	}

	/**
	 * SEC-1937
	 */
	@Test
	public void requestWhenTargettingAuthenticationManagersToCorrespondingHttpElementsThenAuthenticationProceeds()
			throws Exception {
		this.spring.configLocations(this.xml("Sec1937")).autowire();
		// @formatter:off
		MockHttpRequestBuilder basicLoginRequest = get("/first")
				.with(httpBasic("first", "password"))
				.with(csrf());
		this.mvc.perform(basicLoginRequest)
				.andExpect(status().isOk());
		MockHttpRequestBuilder formLoginRequest = post("/second/login")
				.param("username", "second")
				.param("password", "password")
				.with(csrf());
		this.mvc.perform(formLoginRequest)
				.andExpect(redirectedUrl("/"));
		// @formatter:on
	}

	private String xml(String configName) {
		return CONFIG_LOCATION_PREFIX + "-" + configName + ".xml";
	}

	@Controller
	static class BasicController {

		@GetMapping("/first")
		String first() {
			return "ok";
		}

	}

}
