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

package infra.security.config;

/**
 * Contains globally used default Bean IDs for beans created by the namespace support in
 * INFRA Security.
 * <p>
 * These are intended for internal use.
 *
 * @author Ben Alex
 * @author Luke Taylor
 */
public abstract class BeanIds {

  private static final String PREFIX = "infra.security.";

  /**
   * The "global" AuthenticationManager instance, registered by the
   * &lt;authentication-manager&gt; element
   */
  public static final String AUTHENTICATION_MANAGER = PREFIX + "authenticationManager";

  /**
   * External alias for FilterChainProxy bean, for use in web.xml files
   */
  public static final String INFRA_SECURITY_FILTER_CHAIN = "infraSecurityFilterChain";

  public static final String CONTEXT_SOURCE_SETTING_POST_PROCESSOR = PREFIX + "contextSettingPostProcessor";

  public static final String USER_DETAILS_SERVICE = PREFIX + "userDetailsService";

  public static final String USER_DETAILS_SERVICE_FACTORY = PREFIX + "userDetailsServiceFactory";

  public static final String METHOD_ACCESS_MANAGER = PREFIX + "defaultMethodAccessManager";

  public static final String FILTER_CHAIN_PROXY = PREFIX + "filterChainProxy";

  public static final String FILTER_CHAINS = PREFIX + "filterChains";

  public static final String EMBEDDED_UNBOUNDID = PREFIX + "unboundidServerContainer";

  public static final String CONTEXT_SOURCE = PREFIX + "securityContextSource";

  public static final String DEBUG_FILTER = PREFIX + "debugFilter";

}
