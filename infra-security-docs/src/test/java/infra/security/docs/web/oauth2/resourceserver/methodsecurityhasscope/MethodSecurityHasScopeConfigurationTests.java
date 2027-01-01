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

package infra.security.docs.web.oauth2.resourceserver.methodsecurityhasscope;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.security.access.AccessDeniedException;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.test.context.annotation.SecurityTestExecutionListeners;
import infra.security.test.context.support.WithMockUser;
import infra.test.context.junit.jupiter.InfraExtension;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

@ExtendWith(InfraTestContextExtension.class)
@ExtendWith(InfraExtension.class)
@SecurityTestExecutionListeners
public class MethodSecurityHasScopeConfigurationTests {
	public final InfraTestContext infra = new InfraTestContext(this).mockMvcAfterInfraSecurityOk();

	@Autowired
	private MessageService messages;

	@Test
	@WithMockUser(authorities = "SCOPE_message:read")
	void readMessageWhenMessageReadThenAllowed() {
		this.infra.register(MethodSecurityHasScopeConfiguration.class, MessageService.class).autowire();
		this.messages.readMessage();
	}

	@Test
	@WithMockUser
	void readMessageWhenNoScopeThenDenied() {
		this.infra.register(MethodSecurityHasScopeConfiguration.class, MessageService.class).autowire();
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.messages::readMessage);
	}

	@Test
	@WithMockUser(authorities = { "SCOPE_message:read", "FACTOR_BEARER", "FACTOR_X509" })
	void mfaReadMessageWhenMessageReadAndFactorsThenAllowed() {
		this.infra.register(MethodSecurityHasScopeMfaConfiguration.class, MessageService.class).autowire();
		this.messages.readMessage();
	}

	@Test
	@WithMockUser(authorities = { "SCOPE_message:read" })
	void mfaReadMessageWhenMessageReadThenDenied() {
		this.infra.register(MethodSecurityHasScopeMfaConfiguration.class, MessageService.class).autowire();
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.messages::readMessage);
	}

	@Test
	@WithMockUser
	void mfaReadMessageWhenNoScopeThenDenied() {
		this.infra.register(MethodSecurityHasScopeMfaConfiguration.class, MessageService.class).autowire();
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.messages::readMessage);
	}
}
