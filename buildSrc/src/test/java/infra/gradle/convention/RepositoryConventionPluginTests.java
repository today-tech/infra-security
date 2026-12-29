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

package infra.gradle.convention;

import org.gradle.api.Project;
import org.gradle.api.artifacts.dsl.RepositoryHandler;
import org.gradle.api.artifacts.repositories.ArtifactRepository;
import org.gradle.api.artifacts.repositories.MavenArtifactRepository;
import org.gradle.api.plugins.ExtraPropertiesExtension;
import org.gradle.testfixtures.ProjectBuilder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link RepositoryConventionPlugin}.
 */
public class RepositoryConventionPluginTests {

	private Project project = ProjectBuilder.builder().build();

	@BeforeEach
	public void setUp() {
		this.project.getProperties().clear();
	}

	@Test
	public void applyWhenIsReleaseThenShouldIncludeReleaseRepo() {
		this.project.setVersion("1.0.0.RELEASE");
		this.project.getPluginManager().apply(RepositoryConventionPlugin.class);

		RepositoryHandler repositories = this.project.getRepositories();
		assertReleaseRepository(repositories);
	}

	@Test
	public void applyWhenIsMilestoneThenUsesMavenCentral() {
		this.project.setVersion("1.0.0.M1");
		this.project.getPluginManager().apply(RepositoryConventionPlugin.class);

		RepositoryHandler repositories = this.project.getRepositories();
		assertReleaseRepository(repositories);
	}

	@Test
	public void applyWhenIsSnapshotThenShouldIncludeSnapshotRepo() {
		this.project.setVersion("1.0.0.BUILD-SNAPSHOT");
		this.project.getPluginManager().apply(RepositoryConventionPlugin.class);

		RepositoryHandler repositories = this.project.getRepositories();
		assertSnapshotRepository(repositories);
	}

	@Test
	public void applyWhenIsSnapshotWithForceReleaseThenShouldOnlyIncludeReleaseRepo() {
		this.project.getExtensions().getByType(ExtraPropertiesExtension.class)
				.set("forceMavenRepositories", "release");
		this.project.setVersion("1.0.0-SNAPSHOT");
		this.project.getPluginManager().apply(RepositoryConventionPlugin.class);

		RepositoryHandler repositories = this.project.getRepositories();
		assertReleaseRepository(repositories);
	}

	@Test
	public void applyWhenIsReleaseWithForceMilestoneThenUsesMavenCentral() {
		this.project.getExtensions().getByType(ExtraPropertiesExtension.class)
				.set("forceMavenRepositories", "milestone");
		this.project.setVersion("1.0.0.RELEASE");
		this.project.getPluginManager().apply(RepositoryConventionPlugin.class);

		RepositoryHandler repositories = this.project.getRepositories();
		assertReleaseRepository(repositories);
	}

	@Test
	public void applyWhenIsReleaseWithForceSnapshotThenShouldIncludeSnapshotRepo() {
		this.project.getExtensions().getByType(ExtraPropertiesExtension.class)
				.set("forceMavenRepositories", "snapshot");
		this.project.setVersion("1.0.0.RELEASE");
		this.project.getPluginManager().apply(RepositoryConventionPlugin.class);

		RepositoryHandler repositories = this.project.getRepositories();
		assertSnapshotRepository(repositories);
	}

	@Test
	public void applyWhenIsReleaseWithForceLocalThenShouldIncludeReleaseAndLocalRepos() {
		this.project.getExtensions().getByType(ExtraPropertiesExtension.class)
				.set("forceMavenRepositories", "local");
		this.project.setVersion("1.0.0.RELEASE");
		this.project.getPluginManager().apply(RepositoryConventionPlugin.class);

		RepositoryHandler repositories = this.project.getRepositories();
		assertThat(repositories).hasSize(3);
		assertThat((repositories.get(0)).getName()).isEqualTo("MavenLocal");
	}

	@Test
	public void applyWhenLocalAndCustomRepositoriesAreRequestedIncludesBoth() {
		this.project.getExtensions().getByType(ExtraPropertiesExtension.class)
				.set("forceMavenRepositories", "local,https://example.org/maven/");
		this.project.setVersion("1.0.0.RELEASE");
		this.project.getPluginManager().apply(RepositoryConventionPlugin.class);

		RepositoryHandler repositories = this.project.getRepositories();
		assertThat(repositories).hasSize(4);
		assertThat((repositories.get(0)).getName()).isEqualTo("MavenLocal");
		assertThat(((MavenArtifactRepository) repositories.get(3)).getUrl().toString())
				.isEqualTo("https://example.org/maven/");
	}

	private void assertSnapshotRepository(RepositoryHandler repositories) {
		assertThat(repositories).extracting(ArtifactRepository::getName)
				.containsExactly("shibboleth", "MavenRepo", "central-snapshots");
		assertThat(((MavenArtifactRepository) repositories.get(2)).getUrl().toString())
				.isEqualTo("https://central.sonatype.com/repository/maven-snapshots/");
	}

	private void assertReleaseRepository(RepositoryHandler repositories) {
		assertThat(repositories).extracting(ArtifactRepository::getName).containsExactly("shibboleth", "MavenRepo");
		assertThat(((MavenArtifactRepository) repositories.get(1)).getUrl().toString())
				.isEqualTo("https://repo.maven.apache.org/maven2/");
	}

}
