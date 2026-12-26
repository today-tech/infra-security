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

package infra.security.kerberos.client.docs;

import infra.beans.factory.annotation.Value;
import infra.context.annotation.Bean;
import infra.core.io.FileSystemResource;
import infra.security.kerberos.client.config.SunJaasKrb5LoginConfig;
import infra.security.kerberos.client.ldap.KerberosLdapContextSource;
import infra.security.ldap.search.FilterBasedLdapUserSearch;
import infra.security.ldap.userdetails.LdapUserDetailsMapper;
import infra.security.ldap.userdetails.LdapUserDetailsService;

public class KerberosLdapContextSourceConfig {

//tag::snippetA[]
	@Value("${app.ad-server}")
	private String adServer;

	@Value("${app.service-principal}")
	private String servicePrincipal;

	@Value("${app.keytab-location}")
	private String keytabLocation;

	@Value("${app.ldap-search-base}")
	private String ldapSearchBase;

	@Value("${app.ldap-search-filter}")
	private String ldapSearchFilter;

	@Bean
	public KerberosLdapContextSource kerberosLdapContextSource() {
		KerberosLdapContextSource contextSource = new KerberosLdapContextSource(adServer);
		SunJaasKrb5LoginConfig loginConfig = new SunJaasKrb5LoginConfig();
		loginConfig.setKeyTabLocation(new FileSystemResource(keytabLocation));
		loginConfig.setServicePrincipal(servicePrincipal);
		loginConfig.setDebug(true);
		loginConfig.setIsInitiator(true);
		contextSource.setLoginConfig(loginConfig);
		return contextSource;
	}

	@Bean
	public LdapUserDetailsService ldapUserDetailsService() {
		FilterBasedLdapUserSearch userSearch =
				new FilterBasedLdapUserSearch(ldapSearchBase, ldapSearchFilter, kerberosLdapContextSource());
		LdapUserDetailsService service = new LdapUserDetailsService(userSearch);
		service.setUserDetailsMapper(new LdapUserDetailsMapper());
		return service;
	}
//end::snippetA[]

}
