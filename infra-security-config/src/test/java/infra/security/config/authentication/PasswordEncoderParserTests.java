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

package infra.security.config.authentication;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.config.BeanDefinition;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.crypto.bcrypt.BCryptPasswordEncoder;
import infra.test.web.mock.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * @author Rob Winch
 */
@ExtendWith(InfraTestContextExtension.class)
public class PasswordEncoderParserTests {

	public final InfraTestContext spring = new InfraTestContext(this);

	@Autowired
	MockMvc mockMvc;

	@Test
	public void passwordEncoderDefaultsToDelegatingPasswordEncoder() throws Exception {
		this.spring.configLocations(
				"classpath:infra/security/config/authentication/PasswordEncoderParserTests-default.xml")
			.mockMvcAfterInfraSecurityOk()
			.autowire();
		// @formatter:off
		this.mockMvc.perform(get("/").with(httpBasic("user", "password")))
				.andExpect(status().isOk());
		// @formatter:on
	}

	@Test
	public void passwordEncoderDefaultsToPasswordEncoderBean() throws Exception {
		this.spring
			.configLocations(
					"classpath:infra/security/config/authentication/PasswordEncoderParserTests-bean.xml")
			.mockMvcAfterInfraSecurityOk()
			.autowire();
		// @formatter:off
		this.mockMvc.perform(get("/").with(httpBasic("user", "password")))
				.andExpect(status().isOk());
		// @formatter:on
	}

	@Test
	void testCreatePasswordEncoderBeanDefinition() throws Exception {
		String hash = "bcrypt";
		Class<?> expectedBeanClass = BCryptPasswordEncoder.class;

		BeanDefinition beanDefinition = PasswordEncoderParser.createPasswordEncoderBeanDefinition(hash);

		Class<?> actualBeanClass = Class.forName(beanDefinition.getBeanClassName());
		assertThat(actualBeanClass).isEqualTo(expectedBeanClass);
	}

}
