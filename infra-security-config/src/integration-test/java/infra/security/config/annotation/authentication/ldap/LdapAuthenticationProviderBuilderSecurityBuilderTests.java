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

package infra.security.config.annotation.authentication.ldap;

import java.io.IOException;
import java.net.ServerSocket;
import java.util.List;

import javax.naming.directory.SearchControls;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;
import infra.ldap.core.support.BaseLdapPathContextSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import infra.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import infra.security.config.annotation.authentication.configuration.EnableGlobalAuthentication;
import infra.security.config.annotation.configuration.ObjectPostProcessorConfiguration;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.authority.mapping.GrantedAuthoritiesMapper;
import infra.security.crypto.bcrypt.BCryptPasswordEncoder;
import infra.security.ldap.DefaultInfraSecurityContextSource;
import infra.security.ldap.authentication.LdapAuthenticationProvider;
import infra.security.ldap.server.UnboundIdContainer;
import infra.security.ldap.userdetails.LdapAuthoritiesPopulator;
import infra.test.util.ReflectionTestUtils;
import infra.test.web.mock.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestBuilders.formLogin;
import static infra.security.test.web.mock.response.SecurityMockMvcResultMatchers.authenticated;

@ExtendWith(InfraTestContextExtension.class)
public class LdapAuthenticationProviderBuilderSecurityBuilderTests {

	static Integer port;

	public final InfraTestContext context = new InfraTestContext(this);

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private AuthenticationManager authenticationManager;

	@Test
	public void defaultConfiguration() {
		this.context.register(DefaultLdapConfig.class).autowire();
		LdapAuthenticationProvider provider = ldapProvider();
		LdapAuthoritiesPopulator authoritiesPopulator = getAuthoritiesPopulator(provider);
		assertThat(authoritiesPopulator).hasFieldOrPropertyWithValue("groupRoleAttribute", "cn");
		assertThat(authoritiesPopulator).hasFieldOrPropertyWithValue("groupSearchBase", "");
		assertThat(authoritiesPopulator).hasFieldOrPropertyWithValue("groupSearchFilter", "(uniqueMember={0})");
		assertThat(authoritiesPopulator).extracting("searchControls")
			.hasFieldOrPropertyWithValue("searchScope", SearchControls.ONELEVEL_SCOPE);
		assertThat(ReflectionTestUtils.<String>getField(getAuthoritiesMapper(provider), "prefix")).isEqualTo("ROLE_");
	}

	@Test
	public void groupRolesCustom() {
		this.context.register(GroupRolesConfig.class).autowire();
		LdapAuthenticationProvider provider = ldapProvider();

		assertThat(ReflectionTestUtils.<String>getField(getAuthoritiesPopulator(provider), "groupRoleAttribute"))
			.isEqualTo("group");
	}

	@Test
	public void groupSearchCustom() {
		this.context.register(GroupSearchConfig.class).autowire();
		LdapAuthenticationProvider provider = ldapProvider();

		assertThat(ReflectionTestUtils.<String>getField(getAuthoritiesPopulator(provider), "groupSearchFilter"))
			.isEqualTo("ou=groupName");
	}

	@Test
	public void groupSubtreeSearchCustom() {
		this.context.register(GroupSubtreeSearchConfig.class).autowire();
		LdapAuthenticationProvider provider = ldapProvider();

		assertThat(ReflectionTestUtils.<SearchControls>getField(getAuthoritiesPopulator(provider), "searchControls"))
			.extracting("searchScope")
			.isEqualTo(SearchControls.SUBTREE_SCOPE);
	}

	@Test
	public void rolePrefixCustom() {
		this.context.register(RolePrefixConfig.class).autowire();
		LdapAuthenticationProvider provider = ldapProvider();

		assertThat(ReflectionTestUtils.<String>getField(getAuthoritiesMapper(provider), "prefix")).isEqualTo("role_");
	}

	@Test
	public void bindAuthentication() throws Exception {
		this.context.register(BindAuthenticationConfig.class).autowire();

		this.mockMvc.perform(formLogin().user("bob").password("bobspassword"))
			.andExpect(authenticated().withUsername("bob").withRoles("DEVELOPERS"));
	}

	// SEC-2472
	@Test
	public void canUseCryptoPasswordEncoder() throws Exception {
		this.context.register(PasswordEncoderConfig.class).autowire();

		this.mockMvc.perform(formLogin().user("bcrypt").password("password"))
			.andExpect(authenticated().withUsername("bcrypt").withRoles("DEVELOPERS"));
	}

	private LdapAuthenticationProvider ldapProvider() {
		return ((List<LdapAuthenticationProvider>) ReflectionTestUtils.getField(this.authenticationManager,
				"providers"))
			.get(0);
	}

	private LdapAuthoritiesPopulator getAuthoritiesPopulator(LdapAuthenticationProvider provider) {
		return (LdapAuthoritiesPopulator) ReflectionTestUtils.getField(provider, "authoritiesPopulator");
	}

	private GrantedAuthoritiesMapper getAuthoritiesMapper(LdapAuthenticationProvider provider) {
		return (GrantedAuthoritiesMapper) ReflectionTestUtils.getField(provider, "authoritiesMapper");
	}

	static int getPort() throws IOException {
		if (port == null) {
			ServerSocket socket = new ServerSocket(0);
			port = socket.getLocalPort();
			socket.close();
		}
		return port;
	}

	@Configuration
	@EnableWebSecurity
	static class DefaultLdapConfig extends BaseLdapProviderConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			// @formatter:off
			auth
				.ldapAuthentication()
					.contextSource(contextSource())
					.userDnPatterns("uid={0},ou=people");
			// @formatter:on
		}

		@Bean
		AuthenticationManager authenticationManager(AuthenticationConfiguration authenticationConfiguration)
				throws Exception {
			return authenticationConfiguration.getAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class GroupRolesConfig extends BaseLdapProviderConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			// @formatter:off
			auth
				.ldapAuthentication()
					.contextSource(contextSource())
					.userDnPatterns("uid={0},ou=people")
					.groupRoleAttribute("group");
			// @formatter:on
		}

		@Bean
		AuthenticationManager authenticationManager(AuthenticationConfiguration authenticationConfiguration)
				throws Exception {
			return authenticationConfiguration.getAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class GroupSearchConfig extends BaseLdapProviderConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			// @formatter:off
			auth
				.ldapAuthentication()
					.contextSource(contextSource())
					.userDnPatterns("uid={0},ou=people")
					.groupSearchFilter("ou=groupName");
			// @formatter:on
		}

		@Bean
		AuthenticationManager authenticationManager(AuthenticationConfiguration authenticationConfiguration)
				throws Exception {
			return authenticationConfiguration.getAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class GroupSubtreeSearchConfig extends BaseLdapProviderConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			// @formatter:off
			auth
				.ldapAuthentication()
					.contextSource(contextSource())
					.userDnPatterns("uid={0},ou=people")
					.groupSearchFilter("ou=groupName")
					.groupSearchSubtree(true);
			// @formatter:on
		}

		@Bean
		AuthenticationManager authenticationManager(AuthenticationConfiguration authenticationConfiguration)
				throws Exception {
			return authenticationConfiguration.getAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class RolePrefixConfig extends BaseLdapProviderConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			// @formatter:off
			auth
				.ldapAuthentication()
					.contextSource(contextSource())
					.userDnPatterns("uid={0},ou=people")
					.rolePrefix("role_");
			// @formatter:on
		}

		@Bean
		AuthenticationManager authenticationManager(AuthenticationConfiguration authenticationConfiguration)
				throws Exception {
			return authenticationConfiguration.getAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class BindAuthenticationConfig extends BaseLdapServerConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			// @formatter:off
			auth
				.ldapAuthentication()
					.contextSource(contextSource())
					.groupSearchBase("ou=groups")
					.groupSearchFilter("(member={0})")
					.userDnPatterns("uid={0},ou=people");
			// @formatter:on
		}

		@Bean
		AuthenticationManager authenticationManager(AuthenticationConfiguration authenticationConfiguration)
				throws Exception {
			return authenticationConfiguration.getAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class PasswordEncoderConfig extends BaseLdapServerConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			// @formatter:off
			auth
				.ldapAuthentication()
					.contextSource(contextSource())
					.passwordEncoder(new BCryptPasswordEncoder())
					.groupSearchBase("ou=groups")
					.groupSearchFilter("(member={0})")
					.userDnPatterns("uid={0},ou=people");
			// @formatter:on
		}

		@Bean
		AuthenticationManager authenticationManager(AuthenticationConfiguration authenticationConfiguration)
				throws Exception {
			return authenticationConfiguration.getAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	abstract static class BaseLdapServerConfig extends BaseLdapProviderConfig {

		@Bean
		UnboundIdContainer ldapServer() throws Exception {
			UnboundIdContainer unboundIdContainer = new UnboundIdContainer("dc=springframework,dc=org",
					"classpath:/test-server.ldif");
			unboundIdContainer.setPort(getPort());
			return unboundIdContainer;
		}

	}

	@Configuration
	@EnableWebSecurity
	@EnableGlobalAuthentication
	@Import(ObjectPostProcessorConfiguration.class)
	abstract static class BaseLdapProviderConfig {

		@Bean
		BaseLdapPathContextSource contextSource() throws Exception {
			DefaultInfraSecurityContextSource contextSource = new DefaultInfraSecurityContextSource(
					"ldap://127.0.0.1:" + getPort() + "/dc=springframework,dc=org");
			contextSource.setUserDn("uid=admin,ou=system");
			contextSource.setPassword("secret");
			contextSource.afterPropertiesSet();
			return contextSource;
		}

	}

}
