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

package infra.security.config.annotation.web.configurers;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.config.web.PathPatternRequestMatcherBuilderFactoryBean;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static infra.security.config.Customizer.withDefaults;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * Tests for {@link PasswordManagementConfigurer}.
 *
 * @author Evgeniy Cheban
 */
@ExtendWith(InfraTestContextExtension.class)
public class PasswordManagementConfigurerTests {

	public final InfraTestContext spring = new InfraTestContext(this);

	@Autowired
	MockMvc mvc;

	@Test
	public void whenChangePasswordPageNotSetThenDefaultChangePasswordPageUsed() throws Exception {
		this.spring.register(PasswordManagementWithDefaultChangePasswordPageConfig.class).autowire();

		this.mvc.perform(get("/.well-known/change-password"))
			.andExpect(status().isFound())
			.andExpect(redirectedUrl("/change-password"));
	}

	@Test
	public void whenChangePasswordPageSetThenSpecifiedChangePasswordPageUsed() throws Exception {
		this.spring.register(PasswordManagementWithCustomChangePasswordPageConfig.class).autowire();

		this.mvc.perform(get("/.well-known/change-password"))
			.andExpect(status().isFound())
			.andExpect(redirectedUrl("/custom-change-password-page"));
	}

	// gh-19128
	@Test
	public void changePasswordWhenBuilderBeanWithBasePathThenChangePasswordUrlIgnoresBasePath() throws Exception {
		this.spring.register(PasswordManagementBuilderBeanConfig.class).autowire();

		this.mvc.perform(get("/.well-known/change-password"))
			.andExpect(status().isFound())
			.andExpect(redirectedUrl("/change-password"));
	}

	@Test
	public void whenSettingNullChangePasswordPage() {
		PasswordManagementConfigurer configurer = new PasswordManagementConfigurer();
		assertThatIllegalArgumentException().isThrownBy(() -> configurer.changePasswordPage(null))
			.withMessage("changePasswordPage cannot be empty");
	}

	@Test
	public void whenSettingEmptyChangePasswordPage() {
		PasswordManagementConfigurer configurer = new PasswordManagementConfigurer();
		assertThatIllegalArgumentException().isThrownBy(() -> configurer.changePasswordPage(""))
			.withMessage("changePasswordPage cannot be empty");
	}

	@Test
	public void whenSettingBlankChangePasswordPage() {
		PasswordManagementConfigurer configurer = new PasswordManagementConfigurer();
		assertThatIllegalArgumentException().isThrownBy(() -> configurer.changePasswordPage(" "))
			.withMessage("changePasswordPage cannot be empty");
	}

	@Configuration
	@EnableWebSecurity
	static class PasswordManagementWithDefaultChangePasswordPageConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			return http
					.passwordManagement(withDefaults())
					.build();
			// @formatter:on
		}

	}

	// gh-19128
	@Configuration
	@EnableWebSecurity
	static class PasswordManagementBuilderBeanConfig {

		@Bean
		PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
			PathPatternRequestMatcherBuilderFactoryBean bean = new PathPatternRequestMatcherBuilderFactoryBean();
			bean.setBasePath("/spring");
			return bean;
		}

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			return http
					.passwordManagement(withDefaults())
					.build();
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	static class PasswordManagementWithCustomChangePasswordPageConfig {

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
			// @formatter:off
			return http
					.passwordManagement((passwordManagement) -> passwordManagement
						.changePasswordPage("/custom-change-password-page")
					)
					.build();
			// @formatter:on
		}

	}

}
