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

package infra.security.docs.web.test.testmethodmetaannotations;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.method.configuration.EnableMethodSecurity;
import infra.security.config.core.MessageService;
import infra.security.docs.web.test.testmethod.HelloMessageService;
import infra.security.test.context.support.WithMockUser;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(InfraExtension.class)
@ContextConfiguration
public class WithMockUserTests {

	@Autowired
	MessageService messageService;

	@Test
	// tag::snippet[]
	@WithMockUser(username = "admin", roles = {"USER", "ADMIN"})
	// end::snippet[]
	void getMessageWithMockUserAdminRoles() {
		String message = messageService.getMessage();
		assertThat(message)
				.contains("admin")
				.contains("ROLE_ADMIN")
				.contains("ROLE_USER");
	}

	@EnableMethodSecurity
	@Configuration
	static class Config {

		@Bean
		MessageService messageService() {
			return new HelloMessageService();
		}
	}
}
